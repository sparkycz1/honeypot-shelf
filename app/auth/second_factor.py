"""Whether an account still owes a second factor that Settings -> Security
asks for (`SecondFactorRule`) — one rule for every way in: the web pages
(`app.auth.middleware`), the REST API (`app.auth.dependencies`) and the
WebSockets, which the middleware never sees.

Decided on every request from the account's current access and current
second factor, so switching the rule on applies at once to people already
signed in. A passkey counts as much as an authenticator app.

OIDC accounts are exempt: neither is offered for them here, so the rule
would lock them out for good. Their provider is expected to ask.
"""

from __future__ import annotations

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session_policy import SecondFactorRule, load_policy
from app.auth.sessions import must_change_password_first
from app.db.models.access_level import AccessLevel
from app.db.models.user import AuthProvider, User
from app.db.models.user_session import UserSession
from app.db.models.webauthn_credential import WebAuthnCredential

ENROLL_PATH = "/account/totp/enroll"
# All that an account without its required second factor can reach: the two
# ways to set one up, the page both are linked from, and the way out.
_ALLOWED_PATHS = frozenset(
    {
        "/account",
        "/account/activity",
        "/account/confirm",
        "/account/confirm/webauthn/options",
        "/account/confirm/webauthn/verify",
        ENROLL_PATH,
        "/account/webauthn/register/options",
        "/account/webauthn/register/verify",
        "/logout",
    }
)


def applies_to(rule: SecondFactorRule, user: User) -> bool:
    """Pure: does `rule` ask `user` for a second factor at all? Looks at the
    account itself, never at the limits of the API token it came with."""
    if rule is SecondFactorRule.OFF or user.auth_provider == AuthProvider.OIDC:
        return False
    if rule is SecondFactorRule.ALL or user.is_superadmin:
        return True
    return rule is SecondFactorRule.WRITERS and any(
        m.access_level == AccessLevel.READ_WRITE for m in user.memberships
    )


async def is_missing(db: AsyncSession, user: User) -> bool:
    """Asks the database only when the answer depends on a passkey, so an
    account the rule doesn't cover, or one with an authenticator app, costs
    nothing."""
    policy = await load_policy(db)
    if user.totp_enabled or not applies_to(policy.second_factor, user):
        return False
    has_passkey = await db.scalar(select(exists().where(WebAuthnCredential.user_id == user.id)))
    return not has_passkey


async def is_missing_for_session(db: AsyncSession, session: UserSession) -> bool:
    """Not while a superadmin is acting as the account: they can't set up
    the user's own second factor for them. And not before an assigned
    password is replaced: that comes first."""
    return (
        session.impersonator_id is None
        and not must_change_password_first(session)
        and await is_missing(db, session.user)
    )


async def users_without_second_factor(db: AsyncSession) -> list[User]:
    """Active accounts that could have a second factor here and don't."""
    result = await db.execute(
        select(User)
        .where(
            User.is_active.is_(True),
            User.auth_provider != AuthProvider.OIDC,
            User.totp_enabled.is_(False),
            ~exists().where(WebAuthnCredential.user_id == User.id),
        )
        .order_by(User.username)
    )
    return list(result.scalars())


async def has_unfinished_setup(db: AsyncSession, session: UserSession) -> bool:
    """For a WebSocket: true when the account has to replace its password
    or set up a second factor before it may do anything."""
    return must_change_password_first(session) or await is_missing_for_session(db, session)


def allowed_without_second_factor(path: str) -> bool:
    return path in _ALLOWED_PATHS
