"""Settings -> Security: a required second factor (`app.auth.second_factor`),
sign-out after inactivity, and confirming an identity before a sensitive
action (`app.auth.reauth`)."""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.responses import RedirectResponse
from httpx2 import AsyncClient
from sqlalchemy import func, select, update

from app.auth import session_policy
from app.auth.api_tokens import create_api_token
from app.auth.oidc import UNKNOWN_SIGN_IN, signed_in_at
from app.auth.reauth import is_recent, is_recent_for_socket
from app.auth.second_factor import applies_to, has_unfinished_setup
from app.auth.session_policy import SecondFactorRule
from app.auth.sessions import SESSION_COOKIE_NAME, create_session, get_valid_session
from app.core.app_settings import get_or_create_app_settings
from app.db.models.access_level import AccessLevel
from app.db.models.app_settings import AppSettings
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.pending_honeypot import PendingHoneypot
from app.db.models.user import AuthProvider, User
from app.db.models.user_session import UserSession
from app.db.models.webauthn_credential import WebAuthnCredential
from app.services.honeypot_tags import set_honeypot_tags
from app.tasks import jobs
from app.web.routes import auth as auth_routes
from app.web.routes import inform as inform_routes
from tests.conftest import create_company, create_local_user

LoginAs = Callable[..., Awaitable[User]]
_JSON = {"Accept": "application/json"}


async def _set(db_session_factory: Any, **values: object) -> None:
    async with db_session_factory() as db:
        await get_or_create_app_settings(db)
        await db.execute(update(AppSettings).values(**values))
        await db.commit()
    session_policy.invalidate()


async def _age_sessions(db_session_factory: Any, **values: object) -> None:
    async with db_session_factory() as db:
        await db.execute(update(UserSession).values(**values))
        await db.commit()


async def _add_passkey(db_session_factory: Any, user_id: uuid.UUID) -> None:
    async with db_session_factory() as db:
        db.add(
            WebAuthnCredential(
                user_id=user_id,
                name="key",
                credential_id=b"id",
                public_key=b"key",
                sign_count=0,
                device_type="single_device",
                backed_up=False,
            )
        )
        await db.commit()


# --- required second factor ---------------------------------------------------


async def test_who_the_rule_covers(client: AsyncClient, login_as: LoginAs, db_session_factory: Any):
    company = await create_company(db_session_factory)
    reader = await login_as(
        client, username="r", company_id=company.id, access_level=AccessLevel.READ
    )
    writer = await login_as(
        client, username="w", company_id=company.id, access_level=AccessLevel.READ_WRITE
    )
    admin = await login_as(client, username="a", is_superadmin=True)
    async with db_session_factory() as db:
        reader, writer, admin = [
            await db.get_one(User, u.id) for u in (reader, writer, admin)
        ]
        covered = {
            rule: [applies_to(rule, u) for u in (reader, writer, admin)]
            for rule in SecondFactorRule
        }
        assert covered == {
            SecondFactorRule.OFF: [False, False, False],
            SecondFactorRule.SUPERADMINS: [False, False, True],
            SecondFactorRule.WRITERS: [False, True, True],
            SecondFactorRule.ALL: [True, True, True],
        }
        admin.auth_provider = AuthProvider.OIDC
        assert not applies_to(SecondFactorRule.ALL, admin)


async def test_an_account_without_a_second_factor_can_only_set_one_up(
    client: AsyncClient, db_session_factory: Any
):
    await _set(db_session_factory, second_factor_required="superadmins")

    page = await client.get("/dashboard", follow_redirects=False)
    assert (page.status_code, page.headers["location"]) == (303, "/account/totp/enroll")
    assert (await client.get("/events", headers=_JSON)).status_code == 403
    enroll = await client.get("/account/totp/enroll")
    assert enroll.status_code == 200
    assert "needs a second factor" in enroll.text
    assert (await client.get("/account")).status_code == 200

    async with db_session_factory() as db:
        user_id = await db.scalar(select(User.id))
        session = await get_valid_session(db, client.cookies[SESSION_COOKIE_NAME])
        assert session is not None
        assert await has_unfinished_setup(db, session)
    await _add_passkey(db_session_factory, user_id)

    assert (await client.get("/dashboard", follow_redirects=False)).status_code == 200


async def test_an_api_token_needs_the_accounts_second_factor(
    client: AsyncClient, db_session_factory: Any
):
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalar_one()
        _token, raw = await create_api_token(db, user, name="t", expires_at=None)
        user_id = user.id
    headers = {"Authorization": f"Bearer {raw}"}
    assert (await client.get("/api/v1/honeypots", headers=headers)).status_code == 200

    # Turned on through the API: the policy is reported back at once.
    changed = await client.patch(
        "/api/v1/settings/sign-in-policy",
        json={"second_factor_required": "all", "session_idle_timeout_enabled": False},
        headers=headers,
    )
    assert changed.json()["second_factor_required"] == "all"
    assert changed.json()["session_idle_timeout_enabled"] is False

    refused = await client.get("/api/v1/honeypots", headers=headers)
    assert refused.status_code == 403
    inform = await client.post("/api/inform", json={"hostname": "x"}, headers=headers)
    assert inform.status_code == 401
    await _add_passkey(db_session_factory, user_id)
    assert (await client.get("/api/v1/honeypots", headers=headers)).status_code == 200
    policy = await client.get("/api/v1/settings/sign-in-policy", headers=headers)
    assert policy.json()["users_without_second_factor"] == []


async def test_the_policy_api_checks_bounds(client: AsyncClient, db_session_factory: Any):
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalar_one()
        _token, raw = await create_api_token(db, user, name="t", expires_at=None)
    for bad in (
        {"session_idle_timeout_minutes": 1},
        {"reauth_minutes": None},
        {"second_factor_required": "nobody"},
    ):
        response = await client.patch(
            "/api/v1/settings/sign-in-policy",
            json=bad,
            headers={"Authorization": f"Bearer {raw}"},
        )
        assert response.status_code == 422, bad


async def test_settings_page_lists_accounts_without_a_second_factor(
    client: AsyncClient, db_session_factory: Any
):
    user = await create_local_user(db_session_factory, username="bare", password="pw-12345678")
    page = await client.get("/settings?tab=security")
    assert f"/users/{user.id}/edit" in page.text
    assert "2 active accounts have no second factor" in page.text


# --- inactivity -----------------------------------------------------------------


async def test_background_requests_do_not_extend_a_session(
    client: AsyncClient, db_session_factory: Any
):
    before = datetime.now(UTC) - timedelta(minutes=30)
    await _age_sessions(db_session_factory, last_seen_at=before)

    assert (
        await client.get("/account/activity", headers={"X-Background-Refresh": "1"})
    ).status_code == 204
    async with db_session_factory() as db:
        assert (await db.scalar(select(UserSession.last_seen_at))).replace(tzinfo=UTC) == before

    assert (await client.get("/account/activity")).status_code == 204
    async with db_session_factory() as db:
        assert (await db.scalar(select(UserSession.last_seen_at))).replace(tzinfo=UTC) > before


async def test_inactivity_can_be_shortened_and_switched_off(
    client: AsyncClient, db_session_factory: Any
):
    idle = datetime.now(UTC) - timedelta(hours=1)
    await _set(db_session_factory, session_idle_timeout_minutes=30)
    await _age_sessions(db_session_factory, last_seen_at=idle)
    assert (await client.get("/account/activity", headers=_JSON)).status_code == 401

    await _set(db_session_factory, session_idle_timeout_enabled=False)
    await _age_sessions(db_session_factory, expires_at=idle)
    page = await client.get("/dashboard")
    assert page.status_code == 200
    assert "session-idle.js" not in page.text


async def test_a_signed_out_session_stays_out_when_the_timeout_is_switched_off(
    client: AsyncClient, db_session_factory: Any
):
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalar_one()
        _session, forgotten = await create_session(db, user, ip_address=None, user_agent=None)
        await db.execute(
            update(UserSession)
            .where(UserSession.id == _session.id)
            .values(last_seen_at=datetime.now(UTC) - timedelta(hours=13))
        )
        await db.commit()
    await client.get("/settings?tab=security")
    saved = await client.post(
        "/settings/sign-in-policy",
        data={
            "csrf_token": client.cookies["csrftoken"],
            "session_idle_timeout_minutes": "720",
            "session_absolute_max_hours": "720",
            "login_max_failed_attempts": "5",
            "login_lockout_minutes": "15",
            "reauth_minutes": "15",
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    async with db_session_factory() as db:
        assert (await session_policy.load_policy(db)).idle_timeout is None
        assert await get_valid_session(db, forgotten) is None
        assert await get_valid_session(db, client.cookies[SESSION_COOKIE_NAME]) is not None


async def test_pages_carry_the_inactivity_timer(client: AsyncClient):
    page = await client.get("/dashboard")
    assert "session-idle.js" in page.text
    assert f'data-seconds="{12 * 3600}"' in page.text


# --- confirming before a sensitive action -----------------------------------------


@pytest.fixture
async def stale_client(anonymous_client: AsyncClient, db_session_factory: Any) -> AsyncClient:
    """Signed in with a password, long enough ago to be asked for it again."""
    await create_local_user(
        db_session_factory, username="boss", password="right-password-1", is_superadmin=True
    )
    await _set(db_session_factory, reauth_enabled=True, reauth_minutes=15)
    await anonymous_client.get("/login")
    signed_in = await anonymous_client.post(
        "/login",
        data={
            "csrf_token": anonymous_client.cookies["csrftoken"],
            "username": "boss",
            "password": "right-password-1",
        },
        follow_redirects=False,
    )
    assert signed_in.status_code == 303
    await _age_sessions(db_session_factory, verified_at=datetime.now(UTC) - timedelta(minutes=16))
    return anonymous_client


async def test_a_form_is_not_carried_out_until_confirmed(
    stale_client: AsyncClient, db_session_factory: Any
):
    company = await create_company(db_session_factory)
    csrf = {"csrf_token": stale_client.cookies["csrftoken"]}
    delete_url = f"/companies/{company.id}/delete"

    asked = await stale_client.post(delete_url, data=csrf, follow_redirects=False)
    assert asked.status_code == 303
    assert asked.headers["location"].startswith("/account/confirm?next=%2Fcompanies%2F")
    page = await stale_client.get(asked.headers["location"])
    assert "Nothing has been changed yet" in page.text

    wrong = await stale_client.post(
        "/account/confirm", data={**csrf, "password": "nope", "next": "/companies"}
    )
    assert wrong.status_code == 401
    assert "Wrong password." in wrong.text
    async with db_session_factory() as db:
        assert await db.get(Company, company.id) is not None

    right = await stale_client.post(
        "/account/confirm",
        data={**csrf, "password": "right-password-1", "next": "https://evil.example/"},
        follow_redirects=False,
    )
    assert (right.status_code, right.headers["location"]) == (303, "/")
    await stale_client.post(delete_url, data=csrf, follow_redirects=False)
    async with db_session_factory() as db:
        assert await db.get(Company, company.id) is None


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/settings/backup/full"),
        ("POST", "/settings/backup/auto"),
        ("POST", "/settings/backup/auto/run"),
        ("GET", "/settings/backup/auto/files/x.hsb"),
        ("POST", "/settings/ssh-key/generate"),
        ("POST", "/users"),
        ("POST", "/account/api-tokens"),
        ("POST", "/honeypots/bulk/delete"),
    ],
)
async def test_sensitive_routes_ask(stale_client: AsyncClient, method: str, path: str):
    response = await stale_client.request(
        method,
        path,
        data={"csrf_token": stale_client.cookies["csrftoken"]} if method == "POST" else None,
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/account/confirm?")


async def test_switching_it_on_takes_passing_it_once(
    stale_client: AsyncClient, db_session_factory: Any
):
    await _set(db_session_factory, reauth_enabled=False)
    response = await stale_client.post(
        "/settings/sign-in-policy",
        data={
            "csrf_token": stale_client.cookies["csrftoken"],
            "session_idle_timeout_minutes": "720",
            "session_absolute_max_hours": "720",
            "login_max_failed_attempts": "5",
            "login_lockout_minutes": "15",
            "reauth_minutes": "15",
            "reauth_enabled": "1",
        },
        follow_redirects=False,
    )
    assert response.headers["location"].startswith("/account/confirm?")
    async with db_session_factory() as db:
        assert not (await get_or_create_app_settings(db)).reauth_enabled


async def test_the_terminal_asks_and_ordinary_pages_do_not(
    stale_client: AsyncClient, db_session_factory: Any
):
    assert (await stale_client.get("/dashboard", follow_redirects=False)).status_code == 200
    terminal = f"/honeypots/{uuid.uuid4()}/terminal"
    asked = await stale_client.get(terminal, follow_redirects=False)
    assert asked.headers["location"] == "/account/confirm?next=" + terminal.replace("/", "%2F")
    async with db_session_factory() as db:
        session = await get_valid_session(db, stale_client.cookies[SESSION_COOKIE_NAME])
        assert session is not None
        # A page opened just before the limit still gets its connection.
        assert await is_recent_for_socket(db, session)
        session.verified_at = datetime.now(UTC) - timedelta(minutes=18)
        assert not await is_recent_for_socket(db, session)


async def test_nothing_is_asked_when_switched_off_or_impersonating(
    stale_client: AsyncClient, db_session_factory: Any
):
    await _set(db_session_factory, reauth_enabled=False)
    assert (
        await stale_client.get("/account/totp/enroll", follow_redirects=False)
    ).status_code == 200

    await _set(db_session_factory, reauth_enabled=True)
    assert (
        await stale_client.get("/account/totp/enroll", follow_redirects=False)
    ).status_code == 303
    async with db_session_factory() as db:
        boss = await db.scalar(select(User.id))
    await _age_sessions(db_session_factory, impersonator_id=boss)
    assert (
        await stale_client.get("/account/totp/enroll", follow_redirects=False)
    ).status_code == 200


async def test_passkey_registration_tells_the_script_to_confirm(stale_client: AsyncClient):
    response = await stale_client.get("/account/webauthn/register/options", headers=_JSON)
    assert response.status_code == 403


async def test_confirming_with_a_passkey(
    stale_client: AsyncClient, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
):
    csrf = {"csrf_token": stale_client.cookies["csrftoken"], "credential": "{}"}
    verify = "/account/confirm/webauthn/verify"
    assert (await stale_client.get("/account/confirm/webauthn/options")).status_code == 400
    async with db_session_factory() as db:
        user_id = await db.scalar(select(User.id))
    await _add_passkey(db_session_factory, user_id)

    async def matches(*_args: object, **_kwargs: object) -> bool:
        return True

    monkeypatch.setattr(auth_routes, "_passkey_matches", matches)
    # Without a challenge of its own, not even a valid signature counts.
    assert (await stale_client.post(verify, data=csrf)).status_code == 401
    assert (await stale_client.get("/account/confirm/webauthn/options")).status_code == 200
    done = await stale_client.post(
        verify, data={**csrf, "next": "/users/new"}, follow_redirects=False
    )
    assert (done.status_code, done.headers["location"]) == (303, "/users/new")
    assert (
        await stale_client.get("/account/totp/enroll", follow_redirects=False)
    ).status_code == 200


async def test_confirming_at_the_oidc_provider(
    client: AsyncClient, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
):
    await _set(db_session_factory, oidc_enabled=True, oidc_username_claim="u", reauth_enabled=True)
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalar_one()
        user.auth_provider = AuthProvider.OIDC
        username = user.username
        await db.commit()
    asked: list[bool] = []

    async def redirect(_request: Any, _settings: Any, uri: str, *, sign_in_again: bool) -> Any:
        asked.append(sign_in_again)
        return RedirectResponse(uri)

    claims: dict[str, Any] = {"u": username}

    async def callback(_request: Any, _settings: Any) -> dict[str, Any]:
        return claims

    monkeypatch.setattr(auth_routes, "redirect_to_provider", redirect)
    monkeypatch.setattr(auth_routes, "handle_callback", callback)
    old_token = client.cookies[SESSION_COOKIE_NAME]
    # As the app itself would have set it, so that a new one replaces it.
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE_NAME, old_token, domain="testserver.local", path="/")

    page = await client.get("/account/confirm?next=/users")
    assert "/auth/oidc/login?confirm=1&amp;next=/users" in page.text
    confirm = "/auth/oidc/login?confirm=1&next=/users"

    # The provider waved them through, or doesn't say when it last asked:
    # nothing is confirmed, and the session they had stays as it was.
    for auth_time in (None, time.time() - 3 * 3600):
        claims["auth_time"] = auth_time
        await client.get(confirm, follow_redirects=False)
        back = await client.get("/auth/oidc/callback", follow_redirects=False)
        assert "/account/confirm?next=%2Fusers&amp;unconfirmed=1" in back.text
        assert client.cookies[SESSION_COOKIE_NAME] == old_token
    page = await client.get("/account/confirm?unconfirmed=1")
    assert "auth_time" in page.text

    claims["auth_time"] = time.time()
    await client.get(confirm, follow_redirects=False)
    back = await client.get("/auth/oidc/callback", follow_redirects=False)

    assert asked == [True, True, True]
    # A page, not a redirect: the browser holds SameSite=Strict cookies back
    # for a whole redirect chain that another site started.
    assert back.status_code == 200, back.headers["location"]
    assert 'content="0;url=/users"' in back.text
    async with db_session_factory() as db:
        assert await get_valid_session(db, old_token) is None
        fresh = await get_valid_session(db, client.cookies[SESSION_COOKIE_NAME])
        assert fresh is not None
        assert is_recent(fresh, await session_policy.load_policy(db))

    # An ordinary sign-in without a time isn't a proof either.
    del claims["auth_time"]
    await client.get("/auth/oidc/login", follow_redirects=False)
    await client.get("/auth/oidc/callback", follow_redirects=False)
    async with db_session_factory() as db:
        silent = await get_valid_session(db, client.cookies[SESSION_COOKIE_NAME])
        assert silent is not None
        assert not is_recent(silent, await session_policy.load_policy(db))


def test_auth_time_from_the_provider():
    now = datetime.now(UTC)
    for claims in ({}, {"auth_time": None}, {"auth_time": "soon"}, {"auth_time": 10**20}):
        assert signed_in_at(claims) == UNKNOWN_SIGN_IN
    ahead = signed_in_at({"auth_time": now.timestamp() + 3600})
    assert ahead <= datetime.now(UTC)


# --- tags and self-registration -----------------------------------------------------


async def test_tags_of_other_companies_are_not_offered(
    client: AsyncClient, login_as: LoginAs, db_session_factory: Any
):
    mine = await create_company(db_session_factory, name="Mine")
    other = await create_company(db_session_factory, name="Other")
    async with db_session_factory() as db:
        for company, tag in ((mine, "lobby"), (other, "secret-site")):
            honeypot = Honeypot(
                name=f"hp-{tag}",
                ip_address="10.0.0.1",
                companies=[await db.get_one(Company, company.id)],
            )
            db.add(honeypot)
            await db.commit()
            await set_honeypot_tags(db, honeypot, [tag])
            await db.commit()

    everything = await client.get("/honeypots")
    assert "secret-site" in everything.text
    await login_as(client, company_id=mine.id, access_level=AccessLevel.READ_WRITE)
    page = await client.get("/honeypots")
    assert "lobby" in page.text
    assert "secret-site" not in page.text


async def test_self_registrations_are_limited_and_expire(
    anonymous_client: AsyncClient, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(inform_routes, "MAX_PENDING_HONEYPOTS", 2)
    monkeypatch.setattr("app.tasks.jobs.db_session.AsyncSessionLocal", db_session_factory)
    headers = {"Authorization": "Bearer test-only-inform-token-not-for-real-use-000000"}

    async def announce(name: str) -> int:
        response = await anonymous_client.post(
            "/api/inform", json={"hostname": name, "ip_address": "10.0.0.9"}, headers=headers
        )
        return int(response.status_code)

    async def waiting() -> int:
        async with db_session_factory() as db:
            return int(await db.scalar(select(func.count()).select_from(PendingHoneypot)) or 0)

    # The same device again replaces its entry, also when the list is full.
    assert [await announce(n) for n in ("a", "a", "b", "c", "b")] == [201, 201, 201, 429, 201]
    assert await waiting() == 2

    async with db_session_factory() as db:
        await db.execute(
            update(PendingHoneypot)
            .where(PendingHoneypot.reported_hostname == "a")
            .values(created_at=datetime.now(UTC) - timedelta(days=31))
        )
        await db.commit()
    await jobs._purge_old_pending_honeypots()
    assert await waiting() == 1
