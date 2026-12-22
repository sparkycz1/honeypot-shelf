"""Sessions, one-time codes, request origin and response headers: what an
account that lost its access, or someone who copied a code or a cookie,
can still do (nothing)."""

from __future__ import annotations

import types
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pyotp
import pytest
from sqlalchemy import select

from app.auth import totp
from app.auth.login import check_password, consume_recovery_code, consume_totp_code
from app.auth.rate_limit import check_rate_limit
from app.auth.security import hash_password
from app.auth.sessions import SESSION_COOKIE_NAME, create_session, get_valid_session
from app.core.security import encrypt_secret
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.totp_recovery_code import TotpRecoveryCode
from app.db.models.user import AccessLevel, User
from app.db.models.user_session import UserSession
from app.web.routes import terminal_ws
from tests.conftest import _create_user, create_company, create_local_user


async def _csrf(client: Any, path: str = "/account") -> str:
    await client.get(path)
    token: str = client.cookies["csrftoken"]
    return token


# --- sessions ---


async def test_an_active_session_is_written_at_most_once_a_minute(db_session_factory: Any) -> None:
    _, raw = await _create_user(db_session_factory, username="busy")

    async def visit() -> datetime:
        async with db_session_factory() as db:
            session = await get_valid_session(db, raw)
            assert session is not None and session.last_seen_at is not None
            return session.last_seen_at.replace(tzinfo=UTC)

    async def pretend_last_seen(ago: timedelta) -> datetime:
        async with db_session_factory() as db:
            row = (await db.execute(select(UserSession))).scalar_one()
            row.last_seen_at = datetime.now(UTC) - ago
            await db.commit()
            return row.last_seen_at

    recent = await pretend_last_seen(timedelta(seconds=30))
    assert await visit() == recent
    old = await pretend_last_seen(timedelta(seconds=90))
    assert await visit() > old


@pytest.mark.parametrize("change", ["is_active", "is_superadmin"])
async def test_a_borrowed_session_ends_with_the_right_to_borrow_it(
    db_session_factory: Any, change: str
) -> None:
    admin, _ = await _create_user(db_session_factory, username="boss", is_superadmin=True)
    target, _ = await _create_user(db_session_factory, username="target")
    async with db_session_factory() as db:
        db_target = await db.get(User, target.id)
        session, raw = await create_session(db, db_target, ip_address=None, user_agent=None)
        session.impersonator_id = admin.id
        await db.commit()
    async with db_session_factory() as db:
        assert await get_valid_session(db, raw) is not None
        db_admin = await db.get(User, admin.id)
        setattr(db_admin, change, False)
        await db.commit()
    async with db_session_factory() as db:
        assert await get_valid_session(db, raw) is None


async def test_deleting_an_administrator_ends_the_sessions_they_borrowed(
    client: Any, db_session_factory: Any
) -> None:
    admin, _ = await _create_user(db_session_factory, username="boss", is_superadmin=True)
    target, _ = await _create_user(db_session_factory, username="target")
    async with db_session_factory() as db:
        db_target = await db.get(User, target.id)
        session, raw = await create_session(db, db_target, ip_address=None, user_agent=None)
        session.impersonator_id = admin.id
        await db.commit()
    csrf_token = await _csrf(client)
    response = await client.post(f"/users/{admin.id}/delete", data={"csrf_token": csrf_token})
    assert response.status_code == 303
    async with db_session_factory() as db:
        assert await db.get(User, admin.id) is None
        assert await get_valid_session(db, raw) is None


async def test_changing_the_password_signs_out_other_sessions_only(
    anonymous_client: Any, db_session_factory: Any
) -> None:
    user = await create_local_user(
        db_session_factory, username="eva", password="old-password-123456"
    )
    async with db_session_factory() as db:
        db_user = await db.get(User, user.id)
        _, mine = await create_session(db, db_user, ip_address=None, user_agent=None)
        _, other = await create_session(db, db_user, ip_address=None, user_agent=None)
        await db.commit()
    anonymous_client.cookies.set(SESSION_COOKIE_NAME, mine)
    response = await anonymous_client.post(
        "/account/password",
        data={
            "csrf_token": await _csrf(anonymous_client),
            "current_password": "old-password-123456",
            "new_password": "new-password-123456",
            "confirm_password": "new-password-123456",
        },
    )
    assert response.status_code == 303, response.text
    async with db_session_factory() as db:
        assert await get_valid_session(db, mine) is not None
        assert await get_valid_session(db, other) is None


# --- one-time codes ---


async def test_a_totp_code_works_once(db_session_factory: Any) -> None:
    secret = totp.generate_secret()
    user = await create_local_user(
        db_session_factory,
        username="twofa",
        password="a-password-123456",
        totp_secret_encrypted=encrypt_secret(secret),
    )
    code = pyotp.TOTP(secret).now()
    async with db_session_factory() as db:
        db_user = await db.get(User, user.id)
        assert not await consume_totp_code(db, db_user, "000000x")
        assert await consume_totp_code(db, db_user, code)
        assert not await consume_totp_code(db, db_user, code)
        # Nor an older one that is still within the allowed clock drift.
        older = pyotp.TOTP(secret).at(datetime.now(UTC) - timedelta(seconds=30))
        assert not await consume_totp_code(db, db_user, older)


async def test_a_recovery_code_works_once(db_session_factory: Any) -> None:
    user = await create_local_user(db_session_factory, username="eva", password="a-password-123456")
    code = "abcde-01234"
    async with db_session_factory() as db:
        db.add(TotpRecoveryCode(user_id=user.id, code_hash=hash_password(code)))
        await db.commit()
        db_user = await db.get(User, user.id)
        assert await consume_recovery_code(db, db_user, f" {code.upper()} ")
        assert not await consume_recovery_code(db, db_user, code)


def test_only_codes_shaped_like_a_recovery_code_are_compared() -> None:
    assert all(totp.looks_like_recovery_code(code) for code in totp.generate_recovery_codes())
    assert not totp.looks_like_recovery_code("123456")
    assert not totp.looks_like_recovery_code("")


async def test_an_unknown_name_costs_a_password_check_too(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    spent: list[str] = []

    async def spend(password: str) -> None:
        spent.append(password)

    monkeypatch.setattr("app.auth.login.spend_password_check", spend)
    async with db_session_factory() as db:
        result = await check_password(db, None, "nobody", "guess")  # type: ignore[arg-type]
    assert not result.ok
    assert spent == ["guess"]


async def test_a_rate_limit_counter_always_expires() -> None:
    calls: list[tuple[int, bool]] = []

    class _Redis:
        count = 0

        async def incr(self, key: str) -> int:
            self.count += 1
            return self.count

        async def expire(self, key: str, seconds: int, *, nx: bool = False) -> object:
            calls.append((seconds, nx))
            return True

    redis = _Redis()
    assert [await check_rate_limit(redis, "k", limit=1, window_seconds=60) for _ in "ab"] == [
        True,
        False,
    ]
    assert calls == [(60, True), (60, True)]


async def test_a_token_cannot_be_valid_for_ever_by_overflow(client: Any) -> None:
    csrf_token = await _csrf(client)
    response = await client.post(
        "/account/api-tokens",
        data={"csrf_token": csrf_token, "name": "x", "expires_in_days": "999999999"},
    )
    assert "from 1 to 3650" in response.text


# --- where a request comes from ---


async def test_a_write_started_by_another_site_is_refused(client: Any) -> None:
    data = {"csrf_token": await _csrf(client), "name": "Planted"}
    for site in ("cross-site", "same-site"):
        response = await client.post("/companies", data=data, headers={"Sec-Fetch-Site": site})
        assert response.status_code == 403
        assert "another site" in response.text
    # Following a link from elsewhere stays possible, and so does the app itself.
    link = await client.get("/companies", headers={"Sec-Fetch-Site": "cross-site"})
    assert link.status_code == 200
    own = await client.post("/companies", data=data, headers={"Sec-Fetch-Site": "same-origin"})
    assert own.status_code == 303


async def test_a_garbage_csrf_token_is_a_403(client: Any) -> None:
    await _csrf(client)
    response = await client.post("/companies", data={"csrf_token": "ž", "name": "x"})
    assert response.status_code == 403


async def test_inform_refuses_garbage_tokens_and_then_stops_logging(anonymous_client: Any) -> None:
    headers = {"Authorization": "Bearer ž".encode()}
    statuses = [
        (await anonymous_client.post("/api/inform", json={}, headers=headers)).status_code
        for _ in range(31)
    ]
    assert statuses == [401] * 30 + [429]


# --- headers ---


async def test_pages_are_never_stored_and_static_files_are_compressed(client: Any) -> None:
    page = await client.get("/dashboard")
    assert page.headers["cache-control"] == "no-store"
    assert "content-encoding" not in page.headers
    assert page.headers["cross-origin-resource-policy"] == "same-origin"
    assert "script-src 'self'" in page.headers["content-security-policy"]
    css = await client.get("/static/css/style.css?v=1", headers={"Accept-Encoding": "gzip"})
    assert css.headers["content-encoding"] == "gzip"
    assert "immutable" in css.headers["cache-control"]


# --- who sees what ---


async def test_devices_waiting_to_be_added_are_hidden_from_read_only_accounts(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    inform = {"Authorization": "Bearer test-only-inform-token-not-for-real-use-000000"}
    created = await client.post("/api/inform", json={"hostname": "new-pi"}, headers=inform)
    assert created.status_code == 201
    assert "new-pi" in (await client.get("/honeypots")).text
    company = await create_company(db_session_factory)
    await login_as(
        client, username="reader", company_id=company.id, access_level=AccessLevel.READ
    )
    assert "new-pi" not in (await client.get("/honeypots")).text


@pytest.mark.parametrize("path", ["/honeypots/new", "/users/new"])
async def test_a_broken_company_id_in_a_link_is_ignored(client: Any, path: str) -> None:
    assert (await client.get(f"{path}?company_id=nonsense")).status_code == 200


# --- open terminals ---


async def test_an_open_terminal_ends_with_the_access(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    company = await create_company(db_session_factory)
    user, raw = await _create_user(
        db_session_factory,
        username="operator",
        company_id=company.id,
        access_level=AccessLevel.READ_WRITE,
    )
    async with db_session_factory() as db:
        honeypot = Honeypot(name="h", companies=[await db.get(type(company), company.id)])
        honeypot.auth_method = AuthMethod.SSH_KEY
        db.add(honeypot)
        await db.commit()
        honeypot_id: uuid.UUID = honeypot.id

    state = types.SimpleNamespace(db_session_factory=db_session_factory)
    socket: Any = types.SimpleNamespace(
        cookies={SESSION_COOKIE_NAME: raw}, app=types.SimpleNamespace(state=state)
    )
    waits: list[float] = []

    async def next_round(seconds: float) -> None:
        """Stands in for the wait between two checks; before the third one,
        an administrator takes the write access away."""
        waits.append(seconds)
        if len(waits) == 3:
            async with db_session_factory() as db:
                db_user = await db.get(User, user.id)
                db_user.memberships[0].access_level = AccessLevel.READ
                await db.commit()
        assert len(waits) <= 3, "still open after the access ended"

    monkeypatch.setattr("app.web.routes.terminal_ws.asyncio.sleep", next_round)
    await terminal_ws.wait_until_access_ends(socket, honeypot_id)
    assert waits == [terminal_ws.ACCESS_RECHECK_SECONDS] * 3
