"""Single-owner username/password login: bcrypt hashes, JWT in an httpOnly cookie, lockout, CSRF header."""
import os
from contextlib import suppress
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

COOKIE = "waf_session"
SESSION_HOURS = 12
MAX_FAILS = 5
LOCK_MINUTES = 15
CSRF_HEADER = "x-requested-with"


def _secret() -> str:
    return os.environ["JWT_SECRET"]


def hash_pw(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()


def check_pw(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except ValueError:
        return False


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=256)


def build_router(db, client_ip_of) -> tuple[APIRouter, callable]:
    router = APIRouter(prefix="/api/auth")

    async def require_owner(request: Request) -> dict:
        token = request.cookies.get(COOKIE, "")
        if not token:
            raise HTTPException(status_code=401, detail="Not signed in")
        try:
            claims = jwt.decode(token, _secret(), algorithms=["HS256"])
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="Session expired, sign in again")
        user = await db.users.find_one({"username": claims["sub"]}, {"_id": 0, "password_hash": 0})
        if not user or user.get("token_version", 0) != claims.get("tv", 0):
            raise HTTPException(status_code=401, detail="Session no longer valid")
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER) != "waf-lab":
            raise HTTPException(status_code=403, detail="Missing CSRF header")
        return user

    def set_cookie(request: Request, response: Response, user: dict) -> None:
        exp = datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
        token = jwt.encode({"sub": user["username"], "tv": user.get("token_version", 0), "exp": exp}, _secret(), algorithm="HS256")
        secure = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
        response.set_cookie(COOKIE, token, httponly=True, secure=secure, samesite="strict", path="/api", max_age=SESSION_HOURS * 3600)

    @router.post("/login")
    async def login(body: LoginIn, request: Request, response: Response):
        username = body.username.strip().lower()
        key = f"{client_ip_of(request)}|{username}"
        now = datetime.now(timezone.utc)
        att = await db.login_attempts.find_one({"key": key})
        if att and att.get("locked_until") and att["locked_until"].replace(tzinfo=timezone.utc) > now:
            raise HTTPException(status_code=429, detail=f"Too many failed attempts. Try again in {LOCK_MINUTES} minutes.")
        user = await db.users.find_one({"username": username})
        if not user or not check_pw(body.password, user["password_hash"]):
            fails = (att or {}).get("count", 0) + 1
            upd = {"count": fails, "last": now, "expires_at": now + timedelta(hours=1)}
            if fails >= MAX_FAILS:
                upd.update({"locked_until": now + timedelta(minutes=LOCK_MINUTES), "count": 0})
            await db.login_attempts.update_one({"key": key}, {"$set": upd}, upsert=True)
            raise HTTPException(status_code=401, detail="Invalid username or password")
        await db.login_attempts.delete_one({"key": key})
        set_cookie(request, response, user)
        return {"username": user["username"]}

    @router.post("/logout")
    async def logout(request: Request, response: Response):
        token = request.cookies.get(COOKIE, "")
        with suppress(jwt.PyJWTError):
            claims = jwt.decode(token, _secret(), algorithms=["HS256"])
            await db.users.update_one({"username": claims["sub"]}, {"$inc": {"token_version": 1}})  # revoke every issued session
        response.delete_cookie(COOKIE, path="/api")
        return {"ok": True}

    @router.get("/me")
    async def me(user: dict = Depends(require_owner)):
        return {"username": user["username"]}

    @router.post("/password")
    async def change_password(body: PasswordIn, request: Request, response: Response, user: dict = Depends(require_owner)):
        full = await db.users.find_one({"username": user["username"]})
        if not check_pw(body.current_password, full["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is wrong")
        tv = full.get("token_version", 0) + 1
        await db.users.update_one({"username": user["username"]}, {"$set": {"password_hash": hash_pw(body.new_password), "token_version": tv}})
        set_cookie(request, response, {**user, "token_version": tv})
        return {"ok": True}

    return router, require_owner


async def seed_admin(db) -> None:
    """Create the owner from ADMIN_USERNAME / ADMIN_PASSWORD only if no user exists yet."""
    username = os.environ.get("ADMIN_USERNAME", "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD", "")
    if not username or not password or await db.users.count_documents({}) > 0:
        return
    await db.users.insert_one({"username": username, "password_hash": hash_pw(password), "token_version": 0,
                               "created_at": datetime.now(timezone.utc).isoformat()})
