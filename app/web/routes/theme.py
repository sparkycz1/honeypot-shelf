"""Choosing the colour theme: the header toggle and the Account page.

Stored on the account (`app.services.ui_theme`), plus the cookie an older
version kept it in. `base.html` puts the result in `data-theme` on
`<html>`, which picks the palette in `style.css`.

Requires a session like every other page — the sign-in pages always
render dark.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form
from fastapi.responses import RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.core.config import get_settings
from app.core.csrf import verify_csrf
from app.db.models.user import User
from app.db.session import get_db
from app.services import ui_theme
from app.web.redirects import safe_local_path

router = APIRouter()

THEME_COOKIE_NAME = "theme"
_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 365


def _safe_redirect_target(next_path: str) -> str:
    """Only ever redirect to a same-origin relative path — `next_path`
    comes from a form field an attacker could tamper with, so an absolute
    or protocol-relative ("//evil.example") value is rejected in favor of
    a safe default, the same way `app.auth.middleware`'s `next=` handling
    already treats it as untrusted input. See
    `app.web.redirects.safe_local_path`."""
    return safe_local_path(next_path, "/dashboard")


@router.post("/theme", dependencies=[Depends(verify_csrf)])
async def set_theme(
    theme: str = Form(...),
    next: str = Form("/dashboard"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> RedirectResponse:
    # Looked up, not echoed: only ever one of our constants is stored.
    chosen = ui_theme.normalize(theme) or ui_theme.DEFAULT
    account = await db.get(User, current_user.id)
    if account is not None and account.theme != chosen:
        account.theme = chosen
        # Not audited: a display preference, like the Dashboard layout.
        await db.commit()
    response = RedirectResponse(url=_safe_redirect_target(next), status_code=303)
    response.set_cookie(
        THEME_COOKIE_NAME,
        chosen,
        max_age=_COOKIE_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=get_settings().is_production,
    )
    return response
