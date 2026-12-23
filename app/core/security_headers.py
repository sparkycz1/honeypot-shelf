"""The response headers every page, file and API answer carries.

A plain ASGI middleware rather than `@app.middleware("http")`: it only
touches the first message of a response, so it adds nothing measurable to a
static file or a streamed download (Starlette's function-style middleware
wraps every response in a task group and re-streams its body).
"""

from __future__ import annotations

from urllib.parse import parse_qs

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Strict CSP: no inline scripts/styles, no external CDN (htmx and Swagger UI
# are both vendored locally). See wiki/Architecture.md.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)
# Trusted Types: the browser refuses to turn a string into markup or code
# unless the one policy in static/js/trusted-types.js vouches for it.
# Everywhere but the API documentation: Swagger UI writes HTML strings.
TRUSTED_TYPES = "; require-trusted-types-for 'script'; trusted-types default"
_NO_TRUSTED_TYPES = frozenset({"/api"})

_STATIC_PREFIX = "/static/"
# Public files, no account data in them.
_CACHEABLE_PREFIXES = (_STATIC_PREFIX, "/branding/")


def _cache_control(scope: Scope) -> str | None:
    path: str = scope["path"]
    if path.startswith(_STATIC_PREFIX):
        # Templates link every CSS/JS file as `static_url(...)` —
        # `?v=<content hash>` — so a versioned URL can never change
        # content and may be cached for good; anything else must be
        # revalidated (cheap: an ETag 304), or a browser keeps a stale
        # stylesheet or script across upgrades.
        versioned = parse_qs(scope.get("query_string", b"").decode("latin-1")).get("v")
        return "public, max-age=31536000, immutable" if versioned else "no-cache"
    if path.startswith(_CACHEABLE_PREFIXES):
        return None
    # Everything else may show a customer's data: never kept on disk by the
    # browser or a proxy, and not readable with "Back" after signing out.
    return "no-store"


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, *, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                # A page that is not part of the app's own interface (the
                # preview of an e-mail report) brings its own, stricter one.
                headers.setdefault(
                    "Content-Security-Policy",
                    CONTENT_SECURITY_POLICY
                    if scope["path"] in _NO_TRUSTED_TYPES
                    else CONTENT_SECURITY_POLICY + TRUSTED_TYPES,
                )
                headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
                # Severs `window.opener` for any cross-origin page this app
                # opens or is opened by (e.g. an OIDC provider's
                # popup/redirect chain).
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                # No other site may embed or load anything from here.
                headers["Cross-Origin-Resource-Policy"] = "same-origin"
                if self.hsts:
                    headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
                cache_control = _cache_control(scope)
                if cache_control is not None:
                    headers.setdefault("Cache-Control", cache_control)
            await send(message)

        await self.app(scope, receive, send_with_headers)
