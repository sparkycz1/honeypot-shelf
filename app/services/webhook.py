"""Plain JSON webhook delivery for Notifications — the other delivery
channel alongside `app.services.smtp`, for a
`app.db.models.notification_rule.NotificationRule` with
`delivery_channel=webhook`. Ported from an identical debcontrol feature
(a webhook channel on debcontrol's own, differently-scoped
`NotificationRule`).

Deliberately as small as `app.services.smtp`: one POST, one fixed JSON
shape, no retry/signing/templating of its own — `app.services.
notifications` decides *when* to call this and what the payload means;
this module doesn't know what a "notification" is at all, just how to
hand a JSON body to a URL, the same split `send_email`/`app.services.
notifications` already has.

**SSRF guard**: unlike debcontrol (where a `NotificationRule`, webhook
channel included, is admin-authored, superadmin-only), this app's own
`NotificationRule` is self-service — *any* logged-in user, regardless of
access level, can set a webhook URL on their own rule (see
`app.web.routes.notifications`). Without a check, a low-privileged user
could point a webhook at an internal-only address (a cloud metadata
endpoint, another container on the compose network, localhost) and use
the `worker` container as an open network probe/relay.
`validate_webhook_url` resolves the hostname and rejects anything that
isn't a public, routable address, when a rule is saved (fail fast,
readable error) and again at send time. Three ways around it are closed
here for every channel with a URL of the user's own (`post_public_url`):

- the request goes to the very address that was checked, so a name that
  answers differently a moment later (DNS rebinding) changes nothing;
- redirects are not followed, since they could lead inside;
- "public" means globally routable: 100.64.0.0/10 is neither private nor
  public, and it is where NetBird puts its peers.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass

import httpx2

_TIMEOUT_SECONDS = 10
_ALLOWED_SCHEMES = ("http", "https")


class UnsafeWebhookTargetError(ValueError):
    """Raised by `validate_webhook_url`/`send_webhook` when a URL's scheme
    or resolved address isn't safe to let this app's own containers
    connect to — see this module's docstring."""


class WebhookRefusedError(Exception):
    """The other side answered with anything but success."""


# IPv6 addresses that stand for an IPv4 one behind a translating gateway.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not (ip.is_multicast or ip.is_reserved)


def redact_url(url: str) -> str:
    """`https://host[:port]/…` — a webhook URL's path (and query) is usually
    its secret (Discord's `/api/webhooks/<id>/<token>`, Slack's
    `/services/...`, an ntfy topic), so the delivery history and the
    server log keep only where it goes, never how to post there. A URL too
    malformed to split redacts to nothing at all."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "…"
    if not parts.scheme or not parts.hostname:
        return "…"
    host = parts.hostname + (f":{port}" if port else "")
    rest = "/…" if parts.path.strip("/") or parts.query else ""
    return f"{parts.scheme}://{host}{rest}"


def validate_webhook_url(url: str) -> list[str]:
    """The addresses `url` leads to, or `UnsafeWebhookTargetError` unless it
    is http(s), names a host, and every address of that host is public.
    Called from the Notifications save route (immediate, readable feedback)
    and by `post_public_url` right before connecting."""
    parsed = urlsplit(url)
    if parsed.scheme not in _ALLOWED_SCHEMES or not parsed.hostname:
        raise UnsafeWebhookTargetError("Webhook URL must be a plain http:// or https:// address.")
    try:
        addrinfo = socket.getaddrinfo(parsed.hostname, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UnsafeWebhookTargetError(f"Couldn't resolve webhook host: {exc}") from exc
    addresses = list(dict.fromkeys(str(sockaddr[0]) for *_rest, sockaddr in addrinfo))
    if not addresses:
        raise UnsafeWebhookTargetError("Couldn't resolve webhook host.")
    if not all(_is_public(address) for address in addresses):
        raise UnsafeWebhookTargetError(
            "Webhook URL resolves to a non-public address, which this app "
            "refuses to send requests to."
        )
    return addresses


def _uses_proxy(url: httpx2.URL) -> bool:
    return url.scheme in getproxies() and not proxy_bypass(url.host)


def post_public_url(
    url: str, *, headers: dict[str, str] | None = None, **content: Any
) -> httpx2.Response:
    """POST to a URL some user typed in; see this module's docstring for what
    it guards against. Blocking (the name lookup too): call it through
    `asyncio.to_thread`. Does not judge the response's status."""
    addresses = validate_webhook_url(url)
    target = httpx2.URL(url)
    with httpx2.Client(timeout=_TIMEOUT_SECONDS, follow_redirects=False) as client:
        if _uses_proxy(target):
            # The proxy looks the name up and connects, not this app.
            return client.post(target, headers=headers, **content)
        last_error: httpx2.TransportError | None = None
        for address in addresses:
            try:
                return client.post(
                    target.copy_with(host=address),
                    headers={**(headers or {}), "Host": target.netloc.decode("ascii")},
                    # The certificate is still checked against the name.
                    extensions={"sni_hostname": target.host},
                    **content,
                )
            except (httpx2.ConnectError, httpx2.ConnectTimeout) as exc:
                last_error = exc
        assert last_error is not None
        raise last_error


def send_webhook(url: str, payload: dict[str, Any]) -> None:
    """POST `payload` as JSON to `url`; always run this via
    `asyncio.to_thread` from an async caller, same seam
    `app.services.smtp.send_email` already crosses. Raises
    `UnsafeWebhookTargetError`, `WebhookRefusedError` on any non-2xx
    response, or the transport's own error; the caller (`app.services.
    notifications`) decides how to log/swallow them, same as an SMTP
    send failure."""
    response = post_public_url(
        url, json=payload, headers={"User-Agent": "HoneypotShelf-Notifications/1"}
    )
    if not response.is_success:
        raise WebhookRefusedError(f"HTTP {response.status_code}")
