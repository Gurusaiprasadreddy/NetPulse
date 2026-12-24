"""Optional password login. Off until APP_PASSWORD is set, because by default only this computer can connect."""

from collections import defaultdict, deque
import hashlib
import hmac
import secrets
import time

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, Field
from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

COOKIE = "netpulse_session"
PUBLIC_PATHS = {"/api/v1/auth/status", "/api/v1/auth/login", "/api/v1/health"}
MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 60


class Auth:
    """Checks the password and issues signed, expiring session cookies."""

    def __init__(self, password: str, hours: int = 12) -> None:
        self._password = hashlib.sha256(password.encode()).digest() if password else None
        self.max_age = hours * 3600
        # New on every start, so restarting the backend signs everybody out
        self._key = secrets.token_bytes(32)
        self._failures: defaultdict[str, deque[float]] = defaultdict(deque)

    @property
    def required(self) -> bool:
        return self._password is not None

    def _sign(self, expires: str) -> str:
        return hmac.new(self._key, expires.encode(), hashlib.sha256).hexdigest()

    def create_token(self, now: float | None = None) -> str:
        expires = str(int((time.time() if now is None else now) + self.max_age))
        return f"{expires}.{self._sign(expires)}"

    def is_valid(self, token: str | None) -> bool:
        expires, _, signature = (token or "").partition(".")
        # Bytes, because compare_digest rejects non-ASCII text
        if not hmac.compare_digest(signature.encode(), self._sign(expires).encode()):
            return False
        return int(expires) > time.time()

    def allows(self, connection: HTTPConnection) -> bool:
        return not self.required or self.is_valid(connection.cookies.get(COOKIE))

    def login(self, password: str, client: str) -> bool:
        """Compare in constant time. Raises 429 after too many wrong passwords from one address."""
        now = time.monotonic()
        failures = self._failures[client]
        while failures and now - failures[0] > FAILURE_WINDOW_SECONDS:
            failures.popleft()
        if len(failures) >= MAX_FAILURES:
            raise HTTPException(429, "Too many wrong passwords. Wait a minute and try again.")
        if self._password and hmac.compare_digest(hashlib.sha256(password.encode()).digest(), self._password):
            del self._failures[client]
            return True
        failures.append(now)
        return False


class AuthMiddleware:
    """Refuse API calls and WebSockets without a valid session when a password is set."""

    def __init__(self, app: ASGIApp, auth: Auth) -> None:
        self._app = app
        self._auth = auth

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            is_api = scope["path"].startswith("/api/") and scope["path"] not in PUBLIC_PATHS
            if is_api and not self._auth.allows(HTTPConnection(scope)):
                if scope["type"] == "websocket":
                    await receive()  # consume the connect event before refusing
                    await send({"type": "websocket.close", "code": 1008})
                else:
                    await JSONResponse({"detail": "Please sign in"}, 401)(scope, receive, send)
                return
        await self._app(scope, receive, send)


router = APIRouter(prefix="/auth", tags=["Login"])


class LoginRequest(BaseModel):
    password: str = Field(max_length=200)


@router.get("/status")
async def auth_status(request: Request) -> dict[str, bool]:
    auth: Auth = request.app.state.auth
    return {"required": auth.required, "signed_in": auth.allows(request)}


@router.post("/login", status_code=204)
async def login(body: LoginRequest, request: Request, response: Response) -> None:
    auth: Auth = request.app.state.auth
    if auth.required:
        if not auth.login(body.password, request.client.host if request.client else ""):
            raise HTTPException(401, "Wrong password")
        response.set_cookie(
            COOKIE, auth.create_token(), max_age=auth.max_age, httponly=True, samesite="strict",
            secure=request.url.scheme == "https",
        )


@router.post("/logout", status_code=204)
async def logout(response: Response) -> None:
    response.delete_cookie(COOKIE, httponly=True, samesite="strict")
