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
from urllib.parse import parse_qsl, quote, unquote, urlparse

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
    from backend import waf_engine as engine, demo_shop, honeypots, siem, netsec, outbound, eventlog, auth
except ModuleNotFoundError:
    import waf_engine as engine
    import demo_shop
    import honeypots
    import siem
    import netsec
    import outbound
    import eventlog
    import auth

client = AsyncIOMotorClient(os.environ['MONGO_URL'])
db = client[os.environ['DB_NAME']]
ORIGIN_SECRET = os.environ['ORIGIN_SECRET']
RETENTION_DAYS = 30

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
    "jail": [IndexModel([("ip", ASCENDING)], name="ip", unique=True),
             IndexModel([("expires_at", ASCENDING)], name="ttl", expireAfterSeconds=0)],
    "users": [IndexModel([("username", ASCENDING)], name="username", unique=True)],
    "login_attempts": [IndexModel([("key", ASCENDING)], name="key", unique=True),
                       IndexModel([("expires_at", ASCENDING)], name="ttl", expireAfterSeconds=0)],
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


def client_ip_of(request: Request) -> str:
    peer = request.client.host if request.client else "0.0.0.0"
    return netsec.client_ip(peer, request.headers.get("x-forwarded-for", ""))


auth_router, require_owner = auth.build_router(db, client_ip_of)


# ---------- helpers ----------
async def assert_public_host(host: str) -> str:
    return await netsec.resolve_public(host)


def merge_settings(stored: Optional[dict]) -> dict:
    s = engine.default_settings()
    if not stored:
        return s
    for k, v in stored.items():
        if k == "modules":
            for m, cfg in v.items():
                if m in s["modules"]:
                    s["modules"][m].update(cfg)
        elif k in s and isinstance(s[k], dict) and isinstance(v, dict):
            s[k].update(v)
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
    ip = await netsec.resolve_public(parsed.hostname)  # pinned: we connect to exactly this address
    ip_host = f"[{ip}]" if ":" in ip else ip
    netloc = ip_host + (f":{parsed.port}" if parsed.port else "")
    path = quote(wreq.path if wreq.path.startswith("/") else "/" + wreq.path, safe="/%:@!$&'()*+,;=-._~")
    url = f"{parsed.scheme}://{netloc}{parsed.path.rstrip('/')}{path}" + (f"?{wreq.query_string}" if wreq.query_string else "")
    headers = {k: v for k, v in wreq.headers.items() if k not in HOP}
    if "cookie" in headers:
        headers["cookie"] = outbound.strip_cookie(headers["cookie"], auth.COOKIE)
    headers.update({"host": parsed.netloc, "x-forwarded-for": wreq.client_ip, "x-waf-origin-token": site["origin_token"], "x-forwarded-by": "waf-lab"})
    ext = {"sni_hostname": parsed.hostname} if parsed.scheme == "https" else {}
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as c:
        r = await c.request(wreq.method, url, headers=headers, content=body, extensions=ext)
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
        if lk == "set-cookie":
            v = outbound.rewrite_set_cookie(v, base)
        out.setdefault(lk, []).append(v)
    return r.status_code, out, r.content


async def active_jail(ip: str) -> Optional[dict]:
    j = await db.jail.find_one({"ip": ip}, {"_id": 0})
    if j and j["expires_at"].replace(tzinfo=timezone.utc) > datetime.now(timezone.utc):
        return j
    return None


async def jail_ip(ip: str, minutes: int, reason: str, by: str) -> None:
    now = datetime.now(timezone.utc)
    await db.jail.update_one({"ip": ip}, {"$set": {"ip": ip, "reason": reason, "by": by, "jailed_at": now.isoformat(),
                                                   "expires_at": now + timedelta(minutes=minutes)}, "$inc": {"strikes": 1}}, upsert=True)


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


ML_ENGINE_URL = os.getenv("ML_ENGINE_URL", "http://ml-engine:8001")
ML_TIMEOUT = 1.5
ML_SEMAPHORE = asyncio.Semaphore(4)


def build_ml_payload(wreq: engine.WafRequest) -> list[dict]:
    """Extract sanitized, independent user-controlled components for shadow inference."""
    components = []
    max_components = 16
    max_payload_length = 4096

    def add_component(source: str, field_name: str, value) -> None:
        if len(components) >= max_components:
            return

        if SECRET_FIELD_RX.search(str(field_name)):
            return

        if value is None or isinstance(value, (dict, list)):
            return

        payload = str(value).strip()

        if not payload:
            return

        components.append({
            "source": source,
            "field": str(field_name)[:128],
            "payload": payload[:max_payload_length],
        })

    # URL query parameter values
    for key, value in parse_qsl(
        wreq.query_string,
        keep_blank_values=True,
        max_num_fields=100,
    ):
        add_component("query", key, value)

    # Parsed form values
    for key, value in wreq.form.items():
        add_component("form", key, value)

    # Flattened JSON values
    for key, value in wreq.json_args.items():
        add_component("json", key, value)

    return components


async def run_ml_inference(eid: str, components: list[dict]) -> None:
    acquired = False

    try:
        await asyncio.wait_for(
            ML_SEMAPHORE.acquire(),
            timeout=0.01,
        )
        acquired = True

        component_results = []

        for component in components:
            response = await app.state.ml_client.post(
                f"{ML_ENGINE_URL}/predict",
                json={"payload": component["payload"]},
            )
            response.raise_for_status()

            prediction = response.json()

            component_results.append({
                "source": component["source"],
                "field": component["field"],
                **prediction,
            })

        malicious_components = [
            item for item in component_results
            if item["prediction"] == "malicious"
        ]

        # Advisory aggregation only; never used for enforcement.
        overall_prediction = (
            "malicious" if malicious_components else "benign"
        )

        await db.events.update_one(
            {"id": eid},
            {"$set": {
                "ml": {
                    "status": "completed",
                    "prediction": overall_prediction,
                    "aggregation": "any_component_malicious",
                    "component_count": len(component_results),
                    "malicious_components": len(malicious_components),
                    "components": component_results,
                    "model": "codebert-onnx-quantized",
                }
            }},
        )

    except Exception as exc:
        status = (
            "timeout"
            if isinstance(exc, (httpx.TimeoutException, asyncio.TimeoutError))
            else "unavailable"
        )

        logger.warning(
            "ML inference failed for event %s: %s",
            eid,
            type(exc).__name__,
        )

        with suppress(Exception):
            await db.events.update_one(
                {"id": eid},
                {"$set": {
                    "ml": {
                        "status": status,
                        "model": "codebert-onnx-quantized",
                    }
                }},
            )

    finally:
        if acquired:
            ML_SEMAPHORE.release()



SECRET_HEADERS = {"authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-csrf-token"}
SECRET_FIELD_RX = re.compile(r"pass|pwd|token|secret|api[_-]?key|auth|session|otp|card|cvv", re.I)


def redact_headers(headers: dict) -> dict:
    return {k: ("[redacted]" if k in SECRET_HEADERS else v[:512]) for k, v in headers.items() if k != "cookie"}


def redact_body(wreq: engine.WafRequest) -> str:
    """Keep visitors' secrets out of the DB and the Wazuh log (honeypot bodies are kept as intel)."""
    if wreq.form:
        return "&".join(f"{k}={'[redacted]' if SECRET_FIELD_RX.search(k) else v}" for k, v in wreq.form.items())
    return re.sub(r'("[^"]*(?:pass|pwd|token|secret|api_?key|auth|session|otp|card|cvv)[^"]*"\s*:\s*)"[^"]*"', r'\1"[redacted]"', wreq.body or "", flags=re.I)


def finalize(result: dict, settings: dict) -> None:
    rules = result["rules"]
    result["score"] = round(sum(h["score"] for h in rules), 1)
    result["enforced_score"] = engine.enforced_score(rules, settings["modules"])
    result["modules"] = sorted({h["module"] for h in rules})
    t = result["threshold"]
    result["verdict"] = "would_block" if result["score"] >= t else ("suspicious" if result["score"] > 0 else "clean")


def blocked_page(eid: str, reason: str) -> Response:
    return waf_page(403, "403 Forbidden", f"{reason}<br><br>Request ID: {eid}<br>If you think this is a mistake, contact the site owner with this ID.")


#async def process(site: dict, wreq: engine.WafRequest, body: bytes, source: str) -> tuple[Response, dict]:
async def process(
    site: dict,
    wreq: engine.WafRequest,
    body: bytes,
    source: str,
    public_base: Optional[str] = None
) -> tuple[Response, dict]:

    start = time.perf_counter()
    eid = str(uuid.uuid4())
#    base = f"/api/s/{site['slug']}"
    base = public_base or f"/api/s/{site['slug']}"
    settings = await load_settings(profile_id(site))
    enforce = settings["mode"] == "enforce"
    jcfg = settings["jail"]
    country, country_name = await engine.geo_lookup(wreq.client_ip)
    result = engine.evaluate(wreq, settings, site["slug"], country)
    allow = result["allowlisted"]
    jailed = await active_jail(wreq.client_ip) if jcfg["enabled"] and not allow else None
    if jailed:
        result["rules"].append({"id": "910200", "module": "jail", "name": "Source IP is jailed", "severity": "critical", "score": 5.0,
                                "matched": f"{jailed['reason']} · until {jailed['expires_at'].isoformat()[:19]}Z", "location": "REMOTE_ADDR"})
    decoy = engine.honeypot_match(wreq.path, settings)
    if decoy:
        result["rules"].append({"id": "990100", "module": "honeypot", "name": "Honeypot decoy path requested", "severity": "critical",
                                "score": 5.0, "matched": decoy, "location": "REQUEST_PATH"})
    finalize(result, settings)

    action, out_hits = "allowed", []
    if jailed and enforce:
        if jcfg.get("tarpit_seconds"):
            await asyncio.sleep(min(float(jcfg["tarpit_seconds"]), 10))
        resp, action = blocked_page(eid, "Your address is temporarily blocked after suspicious activity."), "jailed"
    elif decoy:
        status, ctype, content, delay = honeypots.respond(decoy, wreq.method)
        if delay:
            await asyncio.sleep(delay)
        resp, action = Response(content=content, status_code=status, media_type=ctype), "honeypot"
    elif enforce and result["enforced_score"] >= result["threshold"]:
        resp, action = blocked_page(eid, "This request was blocked by the web application firewall."), "blocked"
    else:
        if site.get("builtin"):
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
        if settings["outbound"]["enabled"] and not allow:
            out_hits = outbound.inspect_response(resp.status_code, resp.headers.get("content-type", ""), resp.body)
            if out_hits and sum(h["score"] for h in out_hits) >= settings["outbound"]["threshold"] and enforce:
                resp, action = blocked_page(eid, "The response was withheld because it contained sensitive data."), "blocked_response"
    out_score = round(sum(h["score"] for h in out_hits), 1)
    if out_score >= settings["outbound"]["threshold"]:
        result["verdict"] = "would_block"
    elif out_score and result["verdict"] == "clean":
        result["verdict"] = "suspicious"

    jail_reason = None
    if jcfg["enabled"] and not allow and not jailed:
        if decoy and jcfg["on_honeypot"]:
            jail_reason = f"honeypot {decoy}"
        elif jcfg["on_ratelimit"] and any(h["id"] == "912100" for h in result["rules"]):
            jail_reason = "rate limit exceeded"
        if jail_reason and enforce:
            await jail_ip(wreq.client_ip, int(jcfg["minutes"]), jail_reason, "auto")
        elif jail_reason:
            jail_reason = f"would jail: {jail_reason}"

    ml_payload = build_ml_payload(wreq)

    event = {
	"ml": {
   	 	"status": "pending" if ml_payload else "skipped",
    		"component_count": len(ml_payload),
    		"model": "codebert-onnx-quantized",
	},
        "id": eid, "ts": now_iso(), "created_at": datetime.now(timezone.utc), "site": site["slug"], "source": source,
        "client_ip": wreq.client_ip, "country": country, "country_name": country_name,
        "method": wreq.method, "path": wreq.path, "query": wreq.query_string,
        "headers": redact_headers(wreq.headers), "body": wreq.body[:4096] if decoy else redact_body(wreq)[:4096],
        "user_agent": wreq.headers.get("user-agent", ""),
        "verdict": result["verdict"], "score": result["score"], "threshold": result["threshold"],
        "enforced_score": result["enforced_score"], "rules": result["rules"], "modules": result["modules"], "tools": result["tools"],
        "outbound_rules": out_hits, "outbound_score": out_score,
        "allowlisted": allow, "rate": result["rate"], "action": action, "jailed": bool(jailed), "jail_reason": jail_reason,
        "honeypot": bool(decoy), "honeypot_path": decoy, "status_code": resp.status_code,
        "latency_ms": round((time.perf_counter() - start) * 1000, 1), "mode": settings["mode"],
    }
    await db.events.insert_one(dict(event))
    await asyncio.to_thread(eventlog.write, siem.to_ecs(event))
    if ml_payload:
    	spawn(run_ml_inference(eid, ml_payload))

    if decoy:
        await tag_ip(wreq.client_ip, "honeypot-touched")
    if result["tools"]:
        await tag_ip(wreq.client_ip, "scanner")
    if event["verdict"] != "clean":
        spawn(send_webhook(event))
    if settings.get("harden_headers", True):
        for h in outbound.STRIP_HEADERS:
            if h in resp.headers:
                del resp.headers[h]
        for k, v in outbound.HARDEN.items():
            if k not in resp.headers:
                resp.headers[k] = v
    resp.headers["x-request-id"] = eid
    resp.headers["content-security-policy"] = SANDBOX_CSP
    return resp, event


# ---------- the WAF proxy (public) ----------
# Proxied pages run in an opaque origin so their scripts (e.g. reflected XSS) cannot reach the dashboard session.
SANDBOX_CSP = "sandbox allow-scripts allow-forms allow-popups allow-modals allow-top-navigation-by-user-activation"
PROXY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "TRACK", "DEBUG", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"]


#@api_router.api_route("/s/{slug}", methods=PROXY_METHODS, include_in_schema=False)
#@api_router.api_route("/s/{slug}/{path:path}", methods=PROXY_METHODS, include_in_schema=False)
@app.api_route("/shop", methods=PROXY_METHODS, include_in_schema=False)
@app.api_route("/shop/{path:path}", methods=PROXY_METHODS, include_in_schema=False)
@api_router.api_route("/s/{slug}", methods=PROXY_METHODS, include_in_schema=False)
@api_router.api_route("/s/{slug}/{path:path}", methods=PROXY_METHODS, include_in_schema=False)
async def waf_proxy(request: Request, slug: str = "acme", path: str = ""):
    raw = request.scope.get("raw_path", b"").decode("latin-1")

    # Public alias for the built-in Sunflower Shop.
    clean_route = raw.startswith("/shop")
    if clean_route:
        slug = "acme"
        prefix = "/shop"
    else:
        prefix = f"/api/s/{slug}"

    site = await db.sites.find_one({"slug": slug}, {"_id": 0})
    if not site:
        return waf_page(404, "404 Unknown site", "No site with this name is configured on the WAF.")
    if not site.get("attached"):
        return waf_page(503, "503 Site detached", "This site is currently detached from WAF Lab, so the WAF does not forward traffic to it.")

    rel = raw[len(prefix):] if raw.startswith(prefix) else "/" + path
    rel = unquote(rel) or "/"
    body = await request.body()
    body_text = body.decode("utf-8", "replace")
    form, json_args = {}, {}
    ctype = request.headers.get("content-type", "")
    if "application/x-www-form-urlencoded" in ctype:
        form = dict(parse_qsl(body_text, keep_blank_values=True))
    elif "json" in ctype and body_text.strip():
        with suppress(ValueError):
            json_args = engine.flatten_json(json.loads(body_text))
    wreq = engine.WafRequest(method=request.method, path=rel, query_string=request.url.query,
                             headers={k.lower(): v for k, v in request.headers.items()},
                             body=body_text, client_ip=client_ip_of(request), form=form, json_args=json_args)
#    resp, _ = await process(site, wreq, body, "proxy")
    resp, _ = await process(
        site,
        wreq,
        body,
        "proxy",
        public_base=prefix
    )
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
    return {"service": "WAF Lab"}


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
    enforce: bool = True


class JailCfg(BaseModel):
    enabled: bool
    minutes: int = Field(ge=1, le=10080)
    on_honeypot: bool
    on_ratelimit: bool
    tarpit_seconds: float = Field(ge=0, le=10)


class OutboundCfg(BaseModel):
    enabled: bool
    threshold: float = Field(ge=1, le=100)


class ProtocolCfg(BaseModel):
    allowed_methods: list[str]
    max_body_kb: int = Field(ge=1, le=102400)
    max_args: int = Field(ge=1, le=10000)
    max_header_bytes: int = Field(ge=512, le=131072)
    restricted_extensions: list[str]
    allowed_content_types: list[str]


class CustomRule(BaseModel):
    id: str = Field(pattern=r"^9\d{5}$")
    name: str = Field(min_length=1, max_length=80)
    pattern: str = Field(min_length=1, max_length=500)
    severity: str = Field(pattern=r"^(critical|error|warning|notice)$")
    target: str = Field(default="any", pattern=r"^(any|path|args|headers|body)$")
    enabled: bool = True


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
    mode: str = Field(default="detect", pattern=r"^(detect|enforce)$")
    jail: JailCfg
    outbound: OutboundCfg
    protocol: ProtocolCfg
    harden_headers: bool = True
    custom_rules: list[CustomRule] = []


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
    s["protocol"]["allowed_methods"] = [m.strip().upper() for m in s["protocol"]["allowed_methods"] if m.strip()]
    s["protocol"]["restricted_extensions"] = ["." + e.strip().lstrip(".").lower() for e in s["protocol"]["restricted_extensions"] if e.strip()]
    s["protocol"]["allowed_content_types"] = [c.strip().lower() for c in s["protocol"]["allowed_content_types"] if c.strip()]
    if len({r["id"] for r in s["custom_rules"]}) != len(s["custom_rules"]):
        raise HTTPException(status_code=400, detail="Custom rule IDs must be unique")
    for r in s["custom_rules"]:
        try:
            engine.compile_custom(r["pattern"])
        except re.error as exc:
            raise HTTPException(status_code=400, detail=f"Rule {r['id']}: invalid regex ({exc})")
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
    content_type: str = "application/x-www-form-urlencoded"
    user_agent: str = ""
    source_ip: str = ""


BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


async def fire_one(site: dict, f: FireIn, caller_ip: str) -> tuple[Response, dict]:
    ip = f.source_ip.strip() or caller_ip
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Source IP must be a valid IP address")

    headers = {
        "accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "x-waf-playground": "1",
    }

    if f.user_agent.strip() != "-":
        headers["user-agent"] = f.user_agent.strip() or BROWSER_UA

    method = f.method.upper()
    form = {}
    json_args = {}

    if method in ("POST", "PUT", "PATCH") and f.body:
        content_type = f.content_type.strip().lower()

        if content_type not in (
            "application/x-www-form-urlencoded",
            "application/json",
        ):
            raise HTTPException(
                status_code=400,
                detail="Unsupported playground content type",
            )

        headers["content-type"] = content_type

        if content_type == "application/x-www-form-urlencoded":
            form = dict(parse_qsl(f.body, keep_blank_values=True))

        elif content_type == "application/json":
            try:
                parsed_json = json.loads(f.body)
            except (ValueError, TypeError):
                raise HTTPException(
                    status_code=400,
                    detail="Invalid JSON request body",
                )

            json_args = engine.flatten_json(parsed_json)

    path = "/" + f.path.lstrip("/")

    wreq = engine.WafRequest(
        method=method,
        path=path,
        query_string=f.query,
        headers=headers,
        body=f.body,
        client_ip=ip,
        form=form,
        json_args=json_args,
    )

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


class JailIn(BaseModel):
    ip: str
    minutes: int = Field(default=60, ge=1, le=10080)
    reason: str = Field(default="manual", max_length=120)


@api_router.get("/jail")
async def list_jail(_: dict = Depends(require_owner)):
    rows = await db.jail.find({"expires_at": {"$gt": datetime.now(timezone.utc)}}, {"_id": 0}).sort("jailed_at", -1).to_list(500)
    for r in rows:
        r["expires_at"] = r["expires_at"].replace(tzinfo=timezone.utc).isoformat()
    return rows


@api_router.post("/jail")
async def add_jail(body: JailIn, _: dict = Depends(require_owner)):
    try:
        ipaddress.ip_address(body.ip.strip())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")
    await jail_ip(body.ip.strip(), body.minutes, body.reason or "manual", "owner")
    return {"jailed": body.ip.strip()}


@api_router.delete("/jail/{ip}")
async def release_jail(ip: str, _: dict = Depends(require_owner)):
    res = await db.jail.delete_one({"ip": ip})
    return {"released": ip, "found": bool(res.deleted_count)}


@api_router.get("/integrations/eventlog")
async def eventlog_status(_: dict = Depends(require_owner)):
    return eventlog.status()


app.include_router(api_router)
app.include_router(auth_router)


@app.middleware("http")
async def dashboard_security_headers(request: Request, call_next):
    response = await call_next(request)
    if not request.url.path.startswith("/api/s/"):
        response.headers.setdefault("x-content-type-options", "nosniff")
        response.headers.setdefault("x-frame-options", "DENY")
        response.headers.setdefault("referrer-policy", "no-referrer")
        response.headers.setdefault("cache-control", "no-store")
    return response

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


#@app.on_event("startup")
#async def startup():
#    app.state.index_task = asyncio.create_task(ensure_indexes())
#    await seed()
#    await auth.seed_admin(db)


#@app.on_event("shutdown")
#async def shutdown_db_client():
#    app.state.index_task.cancel()
#    with suppress(asyncio.CancelledError):
#        await app.state.index_task
#    client.close()

@app.on_event("startup")
async def startup():
    app.state.index_task = asyncio.create_task(ensure_indexes())

    app.state.ml_client = httpx.AsyncClient(
        timeout=httpx.Timeout(ML_TIMEOUT, connect=0.3),
        limits=httpx.Limits(
            max_connections=8,
            max_keepalive_connections=4,
        ),
    )

    await seed()
    await auth.seed_admin(db)


@app.on_event("shutdown")
async def shutdown_db_client():
    app.state.index_task.cancel()

    with suppress(asyncio.CancelledError):
        await app.state.index_task

    await app.state.ml_client.aclose()
    client.close()

