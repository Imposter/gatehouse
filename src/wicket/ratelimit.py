"""A small in-memory sliding-window rate limiter, per client IP and endpoint."""

from __future__ import annotations

import time
from collections import defaultdict, deque

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send


class SlidingWindow:
    def __init__(self, limit: int, window: float = 60.0):
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True
        t = time.monotonic()
        hits = self._hits[key]
        while hits and hits[0] <= t - self.window:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(t)
        if len(self._hits) > 10_000:  # bound memory: drop idle keys
            for k in [k for k, v in self._hits.items() if not v or v[-1] <= t - self.window]:
                del self._hits[k]
        return True


class RateLimitMiddleware:
    """Limits requests to the given paths. Client IP comes from the ASGI scope, so run uvicorn
    with --proxy-headers and --forwarded-allow-ips behind a reverse proxy."""

    def __init__(self, app: ASGIApp, limits: dict[str, int]):
        self.app = app
        self.windows = {path: SlidingWindow(limit) for path, limit in limits.items()}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("method") != "OPTIONS":
            window = self.windows.get(scope["path"])
            if window is not None:
                client = scope.get("client")
                ip = client[0] if client else "unknown"
                if not window.allow(ip):
                    resp = JSONResponse(
                        {"error": "temporarily_unavailable", "error_description": "rate limit exceeded"},
                        status_code=429,
                        headers={"Retry-After": "60", "Cache-Control": "no-store"},
                    )
                    await resp(scope, receive, send)
                    return
        await self.app(scope, receive, send)
