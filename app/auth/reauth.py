"""Asking "is it still you?" before a sensitive action.

With this switched on (Settings -> Security), a session whose last proof of
identity is older than the set number of minutes has to repeat it before
opening a terminal, deleting something, or changing who can sign in and
how. An unlocked computer or a stolen session cookie is then not enough.

`require_recent_auth` (pages) and `recent_auth_or_back_to` (forms) are route
dependencies; they raise `ReauthRequiredError`, which `reauth_response`
(registered in `app.main`) turns into a trip to `/account/confirm`. A
session opened by impersonation is never asked: the superadmin doesn't know
the user's password, and proved who they are to start it. The REST API isn't
either: it has no session, only a token.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from fastapi import Depends, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session_policy import SignInPolicy, load_policy
from app.db.models.user_session import UserSession
from app.db.session import get_db

CONFIRM_PATH = "/account/confirm"
# The terminal page is checked first and its WebSocket a moment later.
_SOCKET_GRACE = timedelta(minutes=2)


class ReauthRequiredError(Exception):
    """The last proof of identity is too old for this action."""

    def __init__(self, back: str | None) -> None:
        super().__init__("Confirm your identity first.")
        self.back = back


def is_recent(
    session: UserSession, policy: SignInPolicy, *, grace: timedelta = timedelta(0)
) -> bool:
    return policy.reauth_after is None or _is_within(session, policy.reauth_after + grace)


def _is_within(session: UserSession, limit: timedelta) -> bool:
    if session.impersonator_id is not None:
        return True
    verified_at = session.verified_at or session.created_at
    if verified_at.tzinfo is None:  # SQLite in tests drops it
        verified_at = verified_at.replace(tzinfo=UTC)
    return datetime.now(UTC) - verified_at <= limit


async def is_recent_for_socket(db: AsyncSession, session: UserSession) -> bool:
    return is_recent(session, await load_policy(db), grace=_SOCKET_GRACE)


async def _check(request: Request, db: AsyncSession, back: str | None) -> None:
    session: UserSession | None = getattr(request.state, "session", None)
    if session is not None and not is_recent(session, await load_policy(db)):
        raise ReauthRequiredError(back)


def ensure_recent_for_policy(request: Request, *, minutes: int, back: str) -> None:
    """The same check against a rule that isn't in force yet."""
    session: UserSession = request.state.session
    if not _is_within(session, timedelta(minutes=minutes)):
        raise ReauthRequiredError(back)


async def require_recent_auth(request: Request, db: AsyncSession = Depends(get_db)) -> None:
    """For a page: it opens once the person has confirmed."""
    await _check(request, db, None)


def recent_auth_or_back_to(page: str) -> Any:
    """For a form handler. What was sent isn't kept, so confirming leads
    back to `page`, where the action can be started again; `page` may name
    the route's own path parameters (`"/honeypots/{honeypot_id}/edit"`)."""

    async def _dependency(request: Request, db: AsyncSession = Depends(get_db)) -> None:
        await _check(request, db, page.format(**request.path_params))

    return Depends(_dependency)


async def reauth_response(request: Request, exc: Exception) -> Response:
    if request.headers.get("accept", "").startswith("application/json"):
        return JSONResponse(
            {"detail": "Confirm your identity first."}, status_code=status.HTTP_403_FORBIDDEN
        )
    back = exc.back if isinstance(exc, ReauthRequiredError) else None
    if back is None:
        query = request.url.query
        params = {"next": request.url.path + (f"?{query}" if query else "")}
    else:
        params = {"next": back, "repeat": "1"}
    url = f"{CONFIRM_PATH}?{urlencode(params)}"
    if request.headers.get("HX-Request") == "true":
        return Response(status_code=status.HTTP_200_OK, headers={"HX-Redirect": url})
    return RedirectResponse(url=url, status_code=status.HTTP_303_SEE_OTHER)
