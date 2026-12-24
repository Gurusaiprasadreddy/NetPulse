"""Stop other websites open in your browser from controlling this local API."""

from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class OriginGuardMiddleware:
    """Reject state-changing requests and WebSockets that come from an unknown web origin.

    CORS only stops a foreign page from *reading* a reply. It neither blocks simple POSTs nor
    applies to WebSockets, so both are checked here. Tools such as curl send no Origin header
    and are allowed.
    """

    def __init__(self, app: ASGIApp, allowed_origins: list[str]) -> None:
        self._app = app
        self._allowed = set(allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        needs_check = scope["type"] == "websocket" or (
            scope["type"] == "http" and scope["method"] not in _SAFE_METHODS
        )
        if needs_check:
            headers = Headers(scope=scope)
            origin = headers.get("origin")
            same_host = origin is not None and urlsplit(origin).netloc == headers.get("host")
            if origin is not None and not same_host and origin not in self._allowed:
                if scope["type"] == "websocket":
                    await receive()  # consume the connect event before refusing
                    await send({"type": "websocket.close", "code": 1008})
                else:
                    await JSONResponse({"detail": "Origin not allowed"}, 403)(scope, receive, send)
                return
        await self._app(scope, receive, send)
