"""REST API (FastAPI).

Run:  ciphervault serve            (binds 127.0.0.1:8000; put TLS in front for remote use)
Docs: http://127.0.0.1:8000/docs   (OpenAPI / Swagger UI)

Security model
--------------
* POST /api/v1/sessions unlocks the vault and returns a random bearer token.
  Only the token's SHA-256 is kept server-side, mapped to the unlocked vault.
* Sessions expire after 5 minutes idle or 30 minutes total; logging out or
  expiry drops the data key from memory.
* Login attempts are rate limited per client IP on top of per-account lockout.
* API responses carry no-store caching and strict security headers.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from . import __version__, audit, crypto
from .db import Database
from .vault import AuthError, Entry, EntryNotFound, TwoFactorRequired, Vault, VaultLocked


# -- sessions & rate limiting ---------------------------------------------
@dataclass
class _Session:
    vault: Vault
    created: float
    last_seen: float


class SessionStore:
    def __init__(self, idle_seconds: int = 300, absolute_seconds: int = 1800, clock=time.monotonic):
        self.idle, self.absolute, self._clock = idle_seconds, absolute_seconds, clock
        self._sessions: dict[str, _Session] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def create(self, vault: Vault) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._sessions[self._digest(token)] = _Session(vault, now, now)
        return token

    def get(self, token: str) -> Vault | None:
        key, now = self._digest(token), self._clock()
        with self._lock:
            s = self._sessions.get(key)
            if s is None:
                return None
            if now - s.last_seen > self.idle or now - s.created > self.absolute:
                s.vault.lock()
                del self._sessions[key]
                return None
            s.last_seen = now
            return s.vault

    def revoke(self, token: str) -> None:
        with self._lock:
            s = self._sessions.pop(self._digest(token), None)
        if s:
            s.vault.lock()

    def revoke_user(self, username: str) -> None:
        with self._lock:
            for key in [k for k, s in self._sessions.items() if s.vault.username == username]:
                self._sessions.pop(key).vault.lock()


class RateLimiter:
    """Sliding-window limiter: at most `limit` events per `window` seconds per key."""

    def __init__(self, limit: int = 10, window: float = 60.0, clock=time.monotonic):
        self.limit, self.window, self._clock = limit, window, clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


# -- request / response models ---------------------------------------------
class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=1024)


class LoginRequest(Credentials):
    totp: str | None = Field(default=None, max_length=10)


class EntryBody(BaseModel):
    secret: str = Field(max_length=10_000)
    username: str = Field(default="", max_length=500)
    url: str = Field(default="", max_length=2000)
    notes: str = Field(default="", max_length=10_000)
    tags: list[str] = Field(default_factory=list, max_length=50)


class GenerateRequest(BaseModel):
    length: int = Field(default=20, ge=8, le=256)
    symbols: bool = True
    passphrase_words: int | None = Field(default=None, ge=4, le=20)


_SCHEME = "bearer"

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
}


def create_app(db: Database | None = None, db_url: str = "sqlite:///ciphervault.db",
               sessions: SessionStore | None = None, login_limiter: RateLimiter | None = None,
               allow_registration: bool = True) -> FastAPI:
    if db is None:
        db = Database.connect(db_url)
        db.init_schema()
    sessions = sessions or SessionStore()
    limiter = login_limiter or RateLimiter()
    bearer = HTTPBearer(auto_error=False)

    app = FastAPI(title="CipherVault API", version=__version__,
                  description="Zero-knowledge style secret vault with envelope encryption.")
    app.state.db, app.state.sessions = db, sessions

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers.update(SECURITY_HEADERS)
        return response

    def current(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> tuple[Vault, str]:
        vault = sessions.get(creds.credentials) if creds else None
        if vault is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired session",
                                headers={"WWW-Authenticate": "Bearer"})
        return vault, creds.credentials

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.post("/api/v1/users", status_code=201)
    def register(body: Credentials, request: Request):
        if not allow_registration:
            raise HTTPException(403, "registration disabled")
        if not limiter.allow(f"register:{request.client.host if request.client else '?'}"):
            raise HTTPException(429, "too many requests")
        with db.lock:
            try:
                Vault.register(db, body.username, body.password).lock()
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        return {"username": body.username}

    @app.post("/api/v1/sessions")
    def login(body: LoginRequest, request: Request):
        if not limiter.allow(f"login:{request.client.host if request.client else '?'}"):
            raise HTTPException(429, "too many login attempts; slow down",
                                headers={"Retry-After": str(int(limiter.window))})
        with db.lock:
            try:
                vault = Vault.unlock(db, body.username, body.password, body.totp)
            except TwoFactorRequired as exc:
                raise HTTPException(401, "totp_required") from exc
            except AuthError as exc:
                raise HTTPException(401, "invalid credentials") from exc
            except VaultLocked as exc:
                raise HTTPException(423, str(exc)) from exc
        return {"token": sessions.create(vault), "token_type": _SCHEME,
                "idle_timeout": sessions.idle, "max_lifetime": sessions.absolute}

    @app.delete("/api/v1/sessions/current", status_code=204)
    def logout(ctx=Depends(current)):
        sessions.revoke(ctx[1])
        return Response(status_code=204)

    @app.get("/api/v1/entries")
    def list_entries(q: str | None = None, ctx=Depends(current)):
        with db.lock:
            names = ctx[0].search(q) if q else ctx[0].list_names()
        return {"entries": names}

    @app.get("/api/v1/entries/{name}")
    def get_entry(name: str, ctx=Depends(current)):
        with db.lock:
            try:
                e = ctx[0].get(name)
            except EntryNotFound as exc:
                raise HTTPException(404, "entry not found") from exc
        return e.__dict__

    @app.put("/api/v1/entries/{name}")
    def put_entry(name: str, body: EntryBody, response: Response, ctx=Depends(current)):
        with db.lock:
            existed = name in ctx[0].list_names()
            try:
                ctx[0].add(Entry(name=name, **body.model_dump()), overwrite=True)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        response.status_code = 200 if existed else 201
        return {"name": name, "created": not existed}

    @app.delete("/api/v1/entries/{name}", status_code=204)
    def delete_entry(name: str, ctx=Depends(current)):
        with db.lock:
            try:
                ctx[0].delete(name)
            except EntryNotFound as exc:
                raise HTTPException(404, "entry not found") from exc
        return Response(status_code=204)

    @app.get("/api/v1/audit")
    def my_audit(limit: int = 50, ctx=Depends(current)):
        with db.lock:
            events = ctx[0].audit_events(min(max(limit, 1), 500))
        return {"events": [e.__dict__ for e in events]}

    @app.get("/api/v1/audit/verify")
    def verify_audit(ctx=Depends(current)):
        with db.lock:
            report = audit.verify(db)
        return report.__dict__

    @app.post("/api/v1/generate")
    def generate(body: GenerateRequest):
        if body.passphrase_words:
            pw = crypto.generate_passphrase(body.passphrase_words)
            bits, label = crypto.passphrase_strength(body.passphrase_words)
        else:
            pw = crypto.generate_password(body.length, body.symbols)
            bits, label = crypto.password_strength(pw)
        return {"password": pw, "entropy_bits": bits, "strength": label}

    return app
