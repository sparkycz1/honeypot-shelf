"""Guesses that must run out: wrong codes behind a known password, and
passkey challenges answered twice."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pyotp
from webauthn.helpers.structs import UserVerificationRequirement

from app.auth.login import _register_failed_attempt, check_password, verify_totp_step
from app.auth.sessions import create_webauthn_challenge_ticket, take_webauthn_challenge
from app.core.app_settings import get_or_create_app_settings
from app.core.security import encrypt_secret
from app.db.models.user import User
from tests.conftest import FakeRedis, create_local_user
from tests.test_login_two_step import _add_webauthn_credential

PASSWORD = "a-very-good-password-123"


async def _user_with_totp(db_session_factory: Any, username: str) -> tuple[User, str]:
    secret = pyotp.random_base32()
    user = await create_local_user(
        db_session_factory,
        username=username,
        password=PASSWORD,
        totp_enabled=True,
        totp_secret_encrypted=encrypt_secret(secret),
    )
    return user, secret


async def _csrf(client: Any) -> str:
    await client.get("/login")
    return str(client.cookies.get("csrftoken"))


async def test_a_correct_password_does_not_clear_wrong_codes(db_session_factory):
    """Whoever knows the password must not get a fresh set of guesses at the
    code by typing it again."""
    await _user_with_totp(db_session_factory, "guessed")
    async with db_session_factory() as db:
        app_settings = await get_or_create_app_settings(db)
        limit = app_settings.login_max_failed_attempts
        for _ in range(limit):
            result = await check_password(db, app_settings, "guessed", PASSWORD)
            assert result.user is not None
            assert await verify_totp_step(db, result.user, "not-a-code") is False
        blocked = await check_password(db, app_settings, "guessed", PASSWORD)
        assert blocked.reason == "locked_out"


async def test_a_lockout_that_ran_out_starts_the_count_again(db_session_factory):
    user, _secret = await _user_with_totp(db_session_factory, "patient")
    async with db_session_factory() as db:
        loaded = await db.get(User, user.id)
        loaded.failed_login_attempts = 5
        loaded.locked_until = datetime.now(UTC) - timedelta(minutes=1)
        await db.commit()
        app_settings = await get_or_create_app_settings(db)
        await check_password(db, app_settings, "patient", "wrong")
        await db.refresh(loaded)
        assert loaded.failed_login_attempts == 1
        assert loaded.locked_until is None


async def test_guesses_sent_together_after_a_lockout_all_count(db_session_factory):
    user = await create_local_user(db_session_factory, username="burst", password=PASSWORD)
    async with db_session_factory() as db:
        row = await db.get(User, user.id)
        assert row is not None
        row.failed_login_attempts = 5
        row.locked_until = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()
    # Each request read the account before any of them was counted.
    async with db_session_factory() as one, db_session_factory() as two:
        first, second = await one.get(User, user.id), await two.get(User, user.id)
        assert first is not None and second is not None
        await _register_failed_attempt(one, first)
        await _register_failed_attempt(two, second)
        assert (first.failed_login_attempts, second.failed_login_attempts) == (1, 2)


async def test_signing_in_clears_the_failed_attempts(anonymous_client, db_session_factory):
    user = await create_local_user(
        db_session_factory, username="clumsy", password=PASSWORD, failed_login_attempts=3
    )
    response = await anonymous_client.post(
        "/login",
        data={
            "username": "clumsy",
            "password": PASSWORD,
            "csrf_token": await _csrf(anonymous_client),
        },
    )
    assert response.status_code == 303
    async with db_session_factory() as db:
        assert (await db.get(User, user.id)).failed_login_attempts == 0


async def test_a_passkey_challenge_is_answered_once(db_session_factory: Any) -> None:
    user = await create_local_user(db_session_factory, username="keyholder", password=PASSWORD)
    ticket = create_webauthn_challenge_ticket(
        user_id=user.id, challenge=b"challenge", purpose="authenticate"
    )
    redis = FakeRedis()
    assert await take_webauthn_challenge(redis, ticket, purpose="register") is None
    taken = await take_webauthn_challenge(redis, ticket, purpose="authenticate")
    assert taken == (user.id, b"challenge")
    assert await take_webauthn_challenge(redis, ticket, purpose="authenticate") is None


async def test_a_passkey_without_a_password_needs_a_pin_or_fingerprint(
    anonymous_client, db_session_factory
):
    user = await create_local_user(db_session_factory, username="keyed", password=PASSWORD)
    await _add_webauthn_credential(db_session_factory, user.id)

    alone = await anonymous_client.get("/login/webauthn/options", params={"username": "keyed"})
    assert alone.json()["userVerification"] == UserVerificationRequirement.REQUIRED.value

    await anonymous_client.post(
        "/login",
        data={
            "username": "keyed",
            "password": PASSWORD,
            "csrf_token": await _csrf(anonymous_client),
        },
    )
    after_password = await anonymous_client.get("/login/webauthn/options")
    assert after_password.json()["userVerification"] == UserVerificationRequirement.PREFERRED.value
