import asyncio
import ipaddress
import json
import os
import random
import re
import socket
import logging
import time
import uuid
from contextlib import suppress
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, unquote, urlparse, urlencode

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, PlainTextResponse
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field
from pymongo import ASCENDING, DESCENDING, IndexModel, ReturnDocument
from starlette.middleware.cors import CORSMiddleware

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

try:
    from backend.clerk_auth import clerk_router, require_user
    from backend import waf_engine as engine, demo_shop, honeypots, siem
except ModuleNotFoundError:
    from clerk_auth import clerk_router, require_user
    import waf_engine as engine
    import demo_shop
    import honeypots
    import siem

client = AsyncIOMotorClient(os.environ['MONGO_URL'])
db = client[os.environ['DB_NAME']]
ORIGIN_SECRET = os.environ['ORIGIN_SECRET']
RETENTION_DAYS = 30
ENV = "live" if os.environ.get("CLERK_PUBLISHABLE_KEY", "").startswith("pk_live_") else "preview"

INDEXES: dict[str, list[IndexModel]] = {
    "events": [
        IndexModel([("id", ASCENDING)], name="id", unique=True),
        IndexModel([("ts", DESCENDING)], name="ts_desc"),
        IndexModel([("site", ASCENDING), ("ts", DESCENDING)], name="site_ts"),
        IndexModel([("client_ip", ASCENDING), ("ts", DESCENDING)], name="ip_ts"),
        IndexModel([("verdict", ASCENDING)], name="verdict"),
        IndexModel([("created_at", ASCENDING)], name="ttl", expireAfterSeconds=RETENTION_DAYS * 86400),
    ],
    "sites": [IndexModel([("slug", ASCENDING)], name="slug", unique=True)],
    "profiles": [IndexModel([("id", ASCENDING)], name="id", unique=True)],
    "ip_tags": [IndexModel([("ip", ASCENDING)], name="ip", unique=True)],
}

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


async def ensure_indexes() -> None:
    for collection, models in INDEXES.items():
        for model in models:
            try:
                await db[collection].create_indexes([model])
            except Exception as exc:
                logger.error("ensure_indexes(%s.%s): %s", collection, model.document["name"], exc)


app = FastAPI(title="WAF Lab")
api_router = APIRouter(prefix="/api")
_bg_tasks: set = set()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------- owner auth ----------
async def require_owner(user: dict = Depends(require_user)) -> dict:
    doc = await db.owner.find_one_and_update(
        {"_id": f"owner:{ENV}"}, {"$setOnInsert": {"user_id": user["user_id"], "claimed_at": now_iso()}},
        upsert=True, return_document=ReturnDocument.AFTER)
    if doc["user_id"] != user["user_id"]:
        raise HTTPException(status_code=403, detail="This WAF Lab already has an owner. Access refused.")
    return user


# ---------- helpers ----------
async def assert_public_host(host: str) -> None:
    if not host:
        raise HTTPException(status_code=400, detail="Upstream has no host")
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"Cannot resolve {host}")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise HTTPException(status_code=400, detail="Private or internal addresses are refused (SSRF protection)")


def merge_settings(stored: Optional[dict]) -> dict:
    s = engine.default_settings()
    if not stored:
        return s
    for k, v in stored.items():
        if k == "modules":
            for m, cfg in v.items():
                if m in s["modules"]:
                    s["modules"][m].update(cfg)
        elif k in s:
            s[k] = v
    return s


def profile_id(site: dict) -> str:
    return "default" if site.get("use_default_profile", True) else f"site:{site['slug']}"


async def load_settings(pid: str) -> dict:
    doc = await db.profiles.find_one({"id": pid}, {"_id": 0})
    if not doc and pid != "default":
        doc = await db.profiles.find_one({"id": "default"}, {"_id": 0})
    return merge_settings(doc["settings"] if doc else None)


def waf_page(status: int, title: str, msg: str) -> Response:
    body = f"<!doctype html><html><head><title>{title}</title></head><body style='font-family:monospace;background:#06090e;color:#ddd;padding:48px'><h2>{title}</h2><p>{msg}</p><hr><small>WAF Lab</small></body></html>"
    return Response(content=body, status_code=status, media_type="text/html")


HOP = {"host", "connection", "keep-alive", "content-length", "transfer-encoding", "te", "trailer", "upgrade",
       "proxy-authorization", "proxy-authenticate", "content-encoding", "accept-encoding", "x-forwarded-for",
       "x-forwarded-host", "x-forwarded-proto", "x-real-ip"}


async def forward_external(site: dict, wreq: engine.WafRequest, body: bytes, base: str) -> tuple[int, dict, bytes]:
    up = site["upstream"].rstrip("/")
    parsed = urlparse(up)
    await assert_public_host(parsed.hostname)
    url = up + (wreq.path if wreq.path.startswith("/") else "/" + wreq.path) + (f"?{wreq.query_string}" if wreq.query_string else "")
    headers = {k: v for k, v in wreq.headers.items() if k not in HOP}
    headers.update({"x-forwarded-for": wreq.client_ip, "x-waf-origin-token": site["origin_token"], "x-forwarded-by": "waf-lab"})
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as c:
        r = await c.request(wreq.method, url, headers=headers, content=body)
    out = {}
    for k, v in r.headers.multi_items():
        lk = k.lower()
        if lk in HOP or lk in ("content-security-policy", "strict-transport-security"):
            continue
        if lk == "location":
            if v.startswith(up):
                v = base + v[len(up):]
            elif v.startswith("/"):
                v = base + v
        out.setdefault(lk, []).append(v)
    return r.status_code, out, r.content


async def tag_ip(ip: str, tag: str) -> None:
    await db.ip_tags.update_one({"ip": ip}, {"$addToSet": {"tags": tag}, "$set": {"last_seen": now_iso()}}, upsert=True)


async def send_webhook(event: dict) -> None:
    cfg = await db.integrations.find_one({"_id": "webhook"})
    if not cfg or not cfg.get("enabled") or not cfg.get("url"):
        return
    order = {"clean": 0, "suspicious": 1, "would_block": 2}
    if order[event["verdict"]] < order.get(cfg.get("min_verdict", "suspicious"), 1) and not event.get("honeypot"):
        return
    try:
        await assert_public_host(urlparse(cfg["url"]).hostname)
        async with httpx.AsyncClient(timeout=5.0) as c:
            await c.post(cfg["url"], json=siem.to_ecs(event))
    except Exception as exc:
        logger.warning("webhook delivery failed: %s", exc)


def spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _bg_tasks.add(t)
    t.add_done_callback(_bg_tasks.discard)


async def process(site: dict, wreq: engine.WafRequest, body: bytes, source: str) -> tuple[Response, dict]:
    start = time.perf_counter()
    base = f"/api/s/{site['slug']}"
    settings = await load_settings(profile_id(site))
    country, country_name = await engine.geo_lookup(wreq.client_ip)
    result = engine.evaluate(wreq, settings, site["slug"], country)
    decoy = engine.honeypot_match(wreq.path, settings)
    if decoy:
        result["rules"].append({"id": "990100", "module": "honeypot", "name": "Honeypot decoy path requested", "severity": "critical",
                                "score": 5.0, "matched": decoy, "location": "REQUEST_PATH"})
        result["score"] = round(result["score"] + 5.0, 1)
        result["modules"] = sorted(set(result["modules"]) | {"honeypot"})
        result["verdict"] = "would_block" if result["score"] >= result["threshold"] else "suspicious"

    if decoy:
        status, ctype, content, delay = honeypots.respond(decoy, wreq.method)
        if delay:
            await asyncio.sleep(delay)
        resp = Response(content=content, status_code=status, media_type=ctype)
    elif site.get("builtin"):
        status, html_body = demo_shop.handle(wreq.method, wreq.path, dict(parse_qsl(wreq.query_string, keep_blank_values=True)), wreq.form, base)
        resp = Response(content=html_body, status_code=status, media_type="text/html")
    else:
        try:
            status, hdrs, content = await forward_external(site, wreq, body, base)
            resp = Response(content=content, status_code=status)
            for k, vals in hdrs.items():
                for v in vals:
                    resp.raw_headers.append((k.encode("latin-1"), v.encode("latin-1", "replace")))
        except HTTPException as exc:
            resp = waf_page(502, "502 Bad Gateway", exc.detail)
        except httpx.HTTPError as exc:
            resp = waf_page(502, "502 Bad Gateway", f"Upstream unreachable: {type(exc).__name__}")

    eid = str(uuid.uuid4())
    event = {
        "id": eid, "ts": now_iso(), "created_at": datetime.now(timezone.utc), "site": site["slug"], "source": source,
        "client_ip": wreq.client_ip, "country": country, "country_name": country_name,
        "method": wreq.method, "path": wreq.path, "query": wreq.query_string,
        "headers": {k: v[:512] for k, v in wreq.headers.items()}, "body": (wreq.body or "")[:4096],
        "user_agent": wreq.headers.get("user-agent", ""),
        "verdict": result["verdict"], "score": result["score"], "threshold": result["threshold"],
        "rules": result["rules"], "modules": result["modules"], "tools": result["tools"],
        "allowlisted": result["allowlisted"], "rate": result["rate"],
        "honeypot": bool(decoy), "honeypot_path": decoy, "status_code": resp.status_code,
        "latency_ms": round((time.perf_counter() - start) * 1000, 1), "mode": "log-only",
    }
    await db.events.insert_one(dict(event))
    if decoy:
        await tag_ip(wreq.client_ip, "honeypot-touched")
    if result["tools"]:
        await tag_ip(wreq.client_ip, "scanner")
    if event["verdict"] != "clean":
        spawn(send_webhook(event))
    resp.headers["x-request-id"] = eid
    resp.headers["content-security-policy"] = SANDBOX_CSP
    return resp, event


def client_ip_of(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "0.0.0.0")


# ---------- the WAF proxy (public) ----------
# Proxied pages run in an opaque origin so their scripts (e.g. reflected XSS) cannot reach the dashboard session.
SANDBOX_CSP = "sandbox allow-scripts allow-forms allow-popups allow-modals allow-top-navigation-by-user-activation"
PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


@api_router.api_route("/s/{slug}", methods=PROXY_METHODS, include_in_schema=False)
@api_router.api_route("/s/{slug}/{path:path}", methods=PROXY_METHODS, include_in_schema=False)
async def waf_proxy(slug: str, request: Request, path: str = ""):
    site = await db.sites.find_one({"slug": slug}, {"_id": 0})
    if not site:
        return waf_page(404, "404 Unknown site", "No site with this name is configured on the WAF.")
    if not site.get("attached"):
        return waf_page(503, "503 Site detached", "This site is currently detached from WAF Lab, so the WAF does not forward traffic to it.")
    raw = request.scope.get("raw_path", b"").decode("latin-1")
    prefix = f"/api/s/{slug}"
    rel = raw[len(prefix):] if raw.startswith(prefix) else "/" + path
    rel = unquote(rel) or "/"
    body = await request.body()
    body_text = body.decode("utf-8", "replace")
    form = {}
    if "application/x-www-form-urlencoded" in request.headers.get("content-type", ""):
        form = dict(parse_qsl(body_text, keep_blank_values=True))
    wreq = engine.WafRequest(method=request.method, path=rel, query_string=request.url.query,
                             headers={k.lower(): v for k, v in request.headers.items()},
                             body=body_text, client_ip=client_ip_of(request), form=form)
    resp, _ = await process(site, wreq, body, "proxy")
    return resp


@api_router.api_route("/_origin/acme/{path:path}", methods=["GET", "POST"], include_in_schema=False)
async def locked_origin(path: str, request: Request):
    """The hidden origin: refuses anything that didn't come through the WAF."""
    if request.headers.get("x-waf-origin-token") != ORIGIN_SECRET:
        return waf_page(403, "403 Direct origin access refused", "This origin server only accepts traffic forwarded by the WAF (missing or wrong X-WAF-Origin-Token). In production this is enforced by a firewall that only allows the WAF's IPs.")
    status, html_body = demo_shop.handle(request.method, path, dict(request.query_params), {}, "/api/_origin/acme")
    return Response(content=html_body, status_code=status, media_type="text/html")


# ---------- dashboard API (owner only) ----------
@api_router.get("/")
async def root():
    return {"service": "WAF Lab", "mode": "log-only"}


@api_router.get("/me")
async def me(user: dict = Depends(require_owner)):
    return {"owner": True, "user_id": user["user_id"], "env": ENV}


SLUG_RX = re.compile(r"^[a-z0-9-]{2,32}$")


class SiteIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    slug: str
    upstream: str


class SitePatch(BaseModel):
    name: Optional[str] = None
    upstream: Optional[str] = None
    attached: Optional[bool] = None
    use_default_profile: Optional[bool] = None


async def validate_upstream(url: str) -> str:
    p = urlparse(url.strip())
    if p.scheme not in ("http", "https") or not p.hostname:
        raise HTTPException(status_code=400, detail="Upstream must be a full http(s):// URL")
    await assert_public_host(p.hostname)
    return url.strip().rstrip("/")


@api_router.get("/sites")
async def list_sites(_: dict = Depends(require_owner)):
    sites = await db.sites.find({}, {"_id": 0}).sort("created_at", 1).to_list(200)
    for s in sites:
        if s.get("builtin"):
            s["origin_token"] = "(managed internally)"
    return sites


@api_router.post("/sites")
async def create_site(body: SiteIn, _: dict = Depends(require_owner)):
    slug = body.slug.strip().lower()
    if not SLUG_RX.match(slug):
        raise HTTPException(status_code=400, detail="Slug: 2-32 lowercase letters, digits or dashes")
    if await db.sites.find_one({"slug": slug}):
        raise HTTPException(status_code=409, detail="A site with this slug already exists")
    doc = {"slug": slug, "name": body.name.strip(), "upstream": await validate_upstream(body.upstream), "builtin": False,
           "attached": True, "use_default_profile": True, "origin_token": uuid.uuid4().hex, "created_at": now_iso()}
    await db.sites.insert_one(dict(doc))
    return doc


@api_router.patch("/sites/{slug}")
async def update_site(slug: str, body: SitePatch, _: dict = Depends(require_owner)):
    site = await db.sites.find_one({"slug": slug}, {"_id": 0})
    if not site:
        raise HTTPException(status_code=404, detail="Not found")
    upd = body.model_dump(exclude_none=True)
    if "upstream" in upd:
        if site.get("builtin"):
            raise HTTPException(status_code=400, detail="The demo shop's upstream is built in")
        upd["upstream"] = await validate_upstream(upd["upstream"])
    if upd.get("use_default_profile") is False and not await db.profiles.find_one({"id": f"site:{slug}"}):
        base = await load_settings("default")
        await db.profiles.insert_one({"id": f"site:{slug}", "settings": base, "updated_at": now_iso()})
    if upd:
        await db.sites.update_one({"slug": slug}, {"$set": upd})
    return await db.sites.find_one({"slug": slug}, {"_id": 0})


@api_router.delete("/sites/{slug}")
async def delete_site(slug: str, _: dict = Depends(require_owner)):
    site = await db.sites.find_one({"slug": slug})
    if not site:
        raise HTTPException(status_code=404, detail="Not found")
    if site.get("builtin"):
        raise HTTPException(status_code=400, detail="The demo shop can be detached but not deleted")
    await db.sites.delete_one({"slug": slug})
    await db.profiles.delete_one({"id": f"site:{slug}"})
    return {"deleted": slug}


class ModuleCfg(BaseModel):
    enabled: bool
    paranoia: int = Field(ge=1, le=4)
    weight: float = Field(ge=0, le=10)


class RateCfg(BaseModel):
    limit: int = Field(ge=1, le=100000)
    window: int = Field(ge=1, le=3600)


class HoneyCfg(BaseModel):
    enabled: bool
    paths: list[str]


class SettingsIn(BaseModel):
    threshold: float = Field(ge=1, le=100)
    modules: dict[str, ModuleCfg]
    rate_limit: RateCfg
    ip_allow: list[str] = []
    ip_block: list[str] = []
    country_block: list[str] = []
    honeypots: HoneyCfg


def clean_list(items: list[str], kind: str) -> list[str]:
    out = []
    for raw in items:
        v = raw.strip()
        if not v:
            continue
        if kind == "ip":
            try:
                ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid IP or CIDR: {v}")
        elif kind == "country":
            if not re.fullmatch(r"[A-Za-z]{2}", v):
                raise HTTPException(status_code=400, detail=f"Country must be a 2-letter code: {v}")
            v = v.upper()
        elif kind == "path":
            v = "/" + v.lstrip("/")
        out.append(v)
    return out


def resolve_pid(profile: str) -> str:
    return "default" if profile == "default" else f"site:{profile}"


@api_router.get("/settings/{profile}")
async def get_settings(profile: str, _: dict = Depends(require_owner)):
    return {"profile": profile, "settings": await load_settings(resolve_pid(profile))}


@api_router.put("/settings/{profile}")
async def put_settings(profile: str, body: SettingsIn, _: dict = Depends(require_owner)):
    if profile != "default" and not await db.sites.find_one({"slug": profile}):
        raise HTTPException(status_code=404, detail="Unknown site")
    s = body.model_dump()
    s["modules"] = {m: c for m, c in s["modules"].items() if m in engine.MODULES}
    s["ip_allow"] = clean_list(s["ip_allow"], "ip")
    s["ip_block"] = clean_list(s["ip_block"], "ip")
    s["country_block"] = clean_list(s["country_block"], "country")
    s["honeypots"]["paths"] = clean_list(s["honeypots"]["paths"], "path")
    await db.profiles.update_one({"id": resolve_pid(profile)}, {"$set": {"settings": s, "updated_at": now_iso()}}, upsert=True)
    return {"profile": profile, "settings": merge_settings(s)}


@api_router.get("/rules")
async def rules(_: dict = Depends(require_owner)):
    return {"modules": engine.MODULES, "rules": engine.RULE_CATALOG, "explain": engine.EXPLAIN}


LIST_PROJ = {"_id": 0, "headers": 0, "body": 0, "created_at": 0}


def event_filter(site, verdict, ip, q, honeypot, since) -> dict:
    f: dict = {}
    if site:
        f["site"] = site
    if verdict:
        f["verdict"] = {"$in": verdict.split(",")}
    if ip:
        f["client_ip"] = ip
    if honeypot is not None:
        f["honeypot"] = honeypot
    if since:
        f["ts"] = {"$gt": since}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        f["$or"] = [{"path": rx}, {"query": rx}, {"client_ip": rx}, {"user_agent": rx}]
    return f


@api_router.get("/events")
async def list_events(site: Optional[str] = None, verdict: Optional[str] = None, ip: Optional[str] = None,
                      q: Optional[str] = None, honeypot: Optional[bool] = None, since: Optional[str] = None,
                      limit: int = Query(100, ge=1, le=500), _: dict = Depends(require_owner)):
    f = event_filter(site, verdict, ip, q, honeypot, since)
    return await db.events.find(f, LIST_PROJ).sort("ts", -1).limit(limit).to_list(limit)


@api_router.get("/events/{eid}")
async def get_event(eid: str, _: dict = Depends(require_owner)):
    e = await db.events.find_one({"id": eid}, {"_id": 0, "created_at": 0})
    if not e:
        raise HTTPException(status_code=404, detail="Not found")
    e["explanations"] = {m: engine.EXPLAIN[m] for m in e.get("modules", []) if m in engine.EXPLAIN}
    e["normalized"] = {r["location"]: r["matched"] for r in e.get("rules", [])}
    e["ecs"] = siem.to_ecs(e)
    tags = await db.ip_tags.find_one({"ip": e["client_ip"]}, {"_id": 0})
    e["ip_tags"] = tags["tags"] if tags else []
    return e


@api_router.get("/attackers")
async def attackers(site: Optional[str] = None, _: dict = Depends(require_owner)):
    match = {"verdict": {"$ne": "clean"}}
    if site:
        match["site"] = site
    rows = await db.events.aggregate([
        {"$match": match},
        {"$group": {"_id": "$client_ip", "requests": {"$sum": 1}, "total_score": {"$sum": "$score"}, "max_score": {"$max": "$score"},
                    "would_block": {"$sum": {"$cond": [{"$eq": ["$verdict", "would_block"]}, 1, 0]}},
                    "suspicious": {"$sum": {"$cond": [{"$eq": ["$verdict", "suspicious"]}, 1, 0]}},
                    "honeypot_hits": {"$sum": {"$cond": ["$honeypot", 1, 0]}},
                    "tools": {"$addToSet": "$tools"}, "modules": {"$addToSet": "$modules"}, "sites": {"$addToSet": "$site"},
                    "country": {"$first": "$country"}, "country_name": {"$first": "$country_name"},
                    "first_seen": {"$min": "$ts"}, "last_seen": {"$max": "$ts"}}},
        {"$sort": {"total_score": -1}}, {"$limit": 100},
    ]).to_list(100)
    tags = {t["ip"]: t.get("tags", []) for t in await db.ip_tags.find({"ip": {"$in": [r["_id"] for r in rows]}}, {"_id": 0}).to_list(200)}
    out = []
    for r in rows:
        ip = r.pop("_id")
        r["tools"] = sorted({t for ts in r["tools"] for t in ts})
        r["modules"] = sorted({m for ms in r["modules"] for m in ms})
        r["total_score"] = round(r["total_score"], 1)
        out.append({"ip": ip, "tags": tags.get(ip, []), **r})
    return out


@api_router.get("/attackers/{ip}")
async def attacker_timeline(ip: str, _: dict = Depends(require_owner)):
    events = await db.events.find({"client_ip": ip}, LIST_PROJ).sort("ts", -1).limit(200).to_list(200)
    tags = await db.ip_tags.find_one({"ip": ip}, {"_id": 0})
    return {"ip": ip, "tags": tags["tags"] if tags else [], "events": events}


@api_router.get("/stats")
async def stats(site: Optional[str] = None, hours: int = Query(24, ge=1, le=720), _: dict = Depends(require_owner)):
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    f = {"ts": {"$gt": since}}
    if site:
        f["site"] = site
    events = await db.events.find(f, {"_id": 0, "ts": 1, "verdict": 1, "modules": 1, "site": 1, "path": 1, "rules": 1, "country": 1, "honeypot": 1}).sort("ts", -1).limit(10000).to_list(10000)
    bucket_min = 60 if hours >= 6 else 5
    verdicts, modules, sites, paths, payloads, countries, timeline = {}, {}, {}, {}, {}, {}, {}
    for e in events:
        verdicts[e["verdict"]] = verdicts.get(e["verdict"], 0) + 1
        sites[e["site"]] = sites.get(e["site"], 0) + 1
        t = datetime.fromisoformat(e["ts"])
        t = t.replace(minute=(t.minute // bucket_min) * bucket_min if bucket_min < 60 else 0, second=0, microsecond=0).isoformat()
        b = timeline.setdefault(t, {"t": t, "clean": 0, "suspicious": 0, "would_block": 0})
        b[e["verdict"]] += 1
        if e["verdict"] == "clean":
            continue
        for m in e.get("modules", []):
            modules[m] = modules.get(m, 0) + 1
        paths[e["path"]] = paths.get(e["path"], 0) + 1
        countries[e.get("country") or "??"] = countries.get(e.get("country") or "??", 0) + 1
        for r in e.get("rules", []):
            if r["module"] in ("sqli", "xss", "traversal", "cmdi"):
                payloads[r["matched"]] = payloads.get(r["matched"], 0) + 1

    def top(d, n=8):
        return [{"name": k, "count": v} for k, v in sorted(d.items(), key=lambda x: -x[1])[:n]]

    return {"total": len(events), "verdicts": verdicts, "modules": top(modules, 10), "sites": top(sites), "paths": top(paths),
            "payloads": top(payloads), "countries": top(countries), "timeline": sorted(timeline.values(), key=lambda x: x["t"]),
            "honeypot_hits": sum(1 for e in events if e.get("honeypot"))}


# ---------- playground ----------
class FireIn(BaseModel):
    site: str
    method: str = "GET"
    path: str = "/"
    query: str = ""
    body: str = ""
    user_agent: str = ""
    source_ip: str = ""


BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


async def fire_one(site: dict, f: FireIn, caller_ip: str) -> tuple[Response, dict]:
    ip = f.source_ip.strip() or caller_ip
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Source IP must be a valid IP address")
    headers = {"accept": "text/html,application/xhtml+xml,*/*;q=0.8", "x-waf-playground": "1"}
    if f.user_agent.strip() != "-":
        headers["user-agent"] = f.user_agent.strip() or BROWSER_UA
    method = f.method.upper()
    form = {}
    if method in ("POST", "PUT", "PATCH") and f.body:
        headers["content-type"] = "application/x-www-form-urlencoded"
        form = dict(parse_qsl(f.body, keep_blank_values=True))
    path = "/" + f.path.lstrip("/")
    wreq = engine.WafRequest(method=method, path=path, query_string=f.query, headers=headers, body=f.body, client_ip=ip, form=form)
    return await process(site, wreq, f.body.encode(), "playground")


@api_router.get("/playground/presets")
async def presets(_: dict = Depends(require_owner)):
    return {"presets": siem.PRESETS, "sample_ips": siem.SAMPLE_IPS}


async def attached_site(slug: str) -> dict:
    site = await db.sites.find_one({"slug": slug}, {"_id": 0})
    if not site:
        raise HTTPException(status_code=404, detail="Unknown site")
    if not site.get("attached"):
        raise HTTPException(status_code=409, detail="This site is detached. Attach it first.")
    return site


@api_router.post("/playground/fire")
async def fire(body: FireIn, request: Request, _: dict = Depends(require_owner)):
    site = await attached_site(body.site)
    resp, event = await fire_one(site, body, client_ip_of(request))
    event.pop("created_at", None)
    preview = resp.body.decode("utf-8", "replace")[:4000] if hasattr(resp, "body") else ""
    return {"event": event, "response": {"status": resp.status_code, "content_type": resp.media_type, "body": preview}}


class BurstIn(BaseModel):
    site: str


@api_router.post("/playground/burst")
async def burst(body: BurstIn, request: Request, _: dict = Depends(require_owner)):
    site = await attached_site(body.site)
    count = 0
    for p in siem.PRESETS:
        if p["category"] == "honeypot" and "wp-login" in p["path"]:
            continue  # skip the slow-fail login so the burst stays fast
        f = FireIn(site=body.site, method=p["method"], path=p["path"], query=p["query"], body=p["body"],
                   user_agent=p["ua"], source_ip=random.choice(siem.SAMPLE_IPS))
        await fire_one(site, f, client_ip_of(request))
        count += 1
    return {"fired": count}


# ---------- integrations ----------
class WebhookIn(BaseModel):
    url: str = ""
    enabled: bool = False
    min_verdict: str = "suspicious"


@api_router.get("/integrations/webhook")
async def get_webhook(_: dict = Depends(require_owner)):
    cfg = await db.integrations.find_one({"_id": "webhook"}, {"_id": 0})
    return cfg or {"url": "", "enabled": False, "min_verdict": "suspicious"}


@api_router.put("/integrations/webhook")
async def put_webhook(body: WebhookIn, _: dict = Depends(require_owner)):
    if body.min_verdict not in ("suspicious", "would_block"):
        raise HTTPException(status_code=400, detail="min_verdict must be suspicious or would_block")
    if body.url:
        p = urlparse(body.url)
        if p.scheme not in ("http", "https"):
            raise HTTPException(status_code=400, detail="Webhook must be an http(s) URL")
        await assert_public_host(p.hostname)
    doc = body.model_dump()
    await db.integrations.update_one({"_id": "webhook"}, {"$set": doc}, upsert=True)
    return doc


def sample_event() -> dict:
    return {"id": str(uuid.uuid4()), "ts": now_iso(), "site": "acme", "client_ip": "185.220.101.34", "country": "DE", "country_name": "Germany",
            "method": "GET", "path": "/search", "query": "q=' OR 1=1 --", "headers": {}, "body": "", "user_agent": "sqlmap/1.8.2#stable",
            "verdict": "would_block", "score": 15.0, "threshold": 5, "modules": ["bot", "sqli"], "tools": ["sqlmap"], "honeypot": False,
            "honeypot_path": None, "status_code": 200, "latency_ms": 3.2,
            "rules": [{"id": "942100", "module": "sqli", "name": "SQL tautology (quote + OR/AND comparison)", "severity": "critical", "score": 5.0, "matched": "' or 1=1", "location": "ARGS:q"},
                      {"id": "913100", "module": "bot", "name": "Known scanner / attack tool user-agent", "severity": "critical", "score": 5.0, "matched": "sqlmap/1.8.2#stable", "location": "REQUEST_HEADERS:user-agent"}]}


@api_router.post("/integrations/webhook/test")
async def test_webhook(_: dict = Depends(require_owner)):
    cfg = await db.integrations.find_one({"_id": "webhook"})
    if not cfg or not cfg.get("url"):
        raise HTTPException(status_code=400, detail="Save a webhook URL first")
    await assert_public_host(urlparse(cfg["url"]).hostname)
    payload = siem.to_ecs(sample_event())
    payload["tags"].append("test-event")
    try:
        async with httpx.AsyncClient(timeout=8.0) as c:
            r = await c.post(cfg["url"], json=payload)
        return {"delivered": r.is_success, "status_code": r.status_code}
    except httpx.HTTPError as exc:
        return {"delivered": False, "status_code": None, "error": type(exc).__name__}


@api_router.get("/integrations/schema")
async def schema(_: dict = Depends(require_owner)):
    return {"sample": siem.to_ecs(sample_event()), "localfile": siem.WAZUH_LOCALFILE, "syslog": siem.WAZUH_SYSLOG}


@api_router.get("/export/events.jsonl")
async def export_events(site: Optional[str] = None, verdict: Optional[str] = None, _: dict = Depends(require_owner)):
    f = event_filter(site, verdict, None, None, None, None)
    events = await db.events.find(f, {"_id": 0, "created_at": 0}).sort("ts", -1).limit(10000).to_list(10000)
    data = "\n".join(json.dumps(siem.to_ecs(e), default=str) for e in events) + ("\n" if events else "")
    return PlainTextResponse(data, media_type="application/x-ndjson",
                             headers={"content-disposition": "attachment; filename=waf-lab-events.jsonl"})


@api_router.get("/integrations/wazuh/{name}")
async def wazuh_file(name: str):
    files = {"waf_lab_decoders.xml": siem.WAZUH_DECODER, "waf_lab_rules.xml": siem.WAZUH_RULES}
    if name not in files:
        raise HTTPException(status_code=404, detail="Not found")
    return PlainTextResponse(files[name], media_type="application/xml", headers={"content-disposition": f"attachment; filename={name}"})


@api_router.delete("/events")
async def clear_events(site: Optional[str] = None, _: dict = Depends(require_owner)):
    res = await db.events.delete_many({"site": site} if site else {})
    return {"deleted": res.deleted_count}


app.include_router(api_router)
app.include_router(clerk_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=False,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["x-request-id"],
)


async def seed() -> None:
    await db.sites.update_one({"slug": "acme"}, {"$setOnInsert": {
        "slug": "acme", "name": "Acme Supplies (demo shop)", "upstream": "builtin://acme-origin", "builtin": True,
        "attached": True, "use_default_profile": True, "origin_token": "internal", "created_at": now_iso()}}, upsert=True)
    await db.profiles.update_one({"id": "default"}, {"$setOnInsert": {"id": "default", "settings": engine.default_settings(), "updated_at": now_iso()}}, upsert=True)


@app.on_event("startup")
async def startup():
    app.state.index_task = asyncio.create_task(ensure_indexes())
    await seed()


@app.on_event("shutdown")
async def shutdown_db_client():
    app.state.index_task.cancel()
    with suppress(asyncio.CancelledError):
        await app.state.index_task
    client.close()
