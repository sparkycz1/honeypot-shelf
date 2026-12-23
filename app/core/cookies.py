"""Names of the cookies that carry a sign-in.

In production they get the `__Host-` prefix: a browser accepts such a cookie
only over HTTPS, for the whole site and without a `Domain`, so a neighbouring
subdomain can neither set nor replace it. A development instance on plain
HTTP keeps the bare name — browsers refuse the prefix there.
"""

from __future__ import annotations

from starlette.responses import Response

from app.core.config import get_settings


def host_cookie_name(name: str) -> str:
    return f"__Host-{name}" if get_settings().is_production else name


def delete_host_cookie(response: Response, name: str) -> None:
    """Deleting one takes the same attributes as setting it: a browser
    ignores a `__Host-` cookie sent without `Secure`, even an expired one."""
    response.delete_cookie(
        name, secure=get_settings().is_production, httponly=True, samesite="strict"
    )
