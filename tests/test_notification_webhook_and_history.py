"""Webhook delivery, "Send test", and notification history — extensions
to Notifications ported from an identical debcontrol feature (a1c962b:
webhook delivery, notification history/retention, send-test button),
adapted to this app's self-service `NotificationRule` model (see
`app.services.notifications`'s module docstring)."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from sqlalchemy import select

from app.auth.rate_limit import SENDS_BY_HAND
from app.core.app_settings import get_or_create_app_settings
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.notification_log import NotificationChannel, NotificationKind, NotificationLog
from app.db.models.notification_rule import NotificationRule, NotificationScope
from app.db.models.user import AccessLevel, AuthProvider, User
from app.services import webhook
from app.services.webhook import UnsafeWebhookTargetError, validate_webhook_url
from tests.conftest import _create_user, create_company


def _csrf_from(response) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert match, "no csrf_token found in response"
    return match.group(1)


# --- validate_webhook_url (SSRF guard) --------------------------------------


def test_validate_webhook_url_rejects_non_http_scheme():
    with pytest.raises(UnsafeWebhookTargetError):
        validate_webhook_url("ftp://example.com/hook")


def test_validate_webhook_url_rejects_loopback():
    with pytest.raises(UnsafeWebhookTargetError):
        validate_webhook_url("http://127.0.0.1:8080/hook")


def test_validate_webhook_url_rejects_link_local_metadata_address():
    with pytest.raises(UnsafeWebhookTargetError):
        validate_webhook_url("http://169.254.169.254/latest/meta-data")


def test_validate_webhook_url_rejects_private_hostname():
    with pytest.raises(UnsafeWebhookTargetError):
        validate_webhook_url("http://localhost/hook")


def test_validate_webhook_url_accepts_a_public_address():
    # 93.184.216.34 is example.com's long-standing public IP — resolving a
    # real public hostname requires DNS the test sandbox may not have, so
    # this validates a URL whose hostname is already a public IP literal.
    validate_webhook_url("https://93.184.216.34/hook")


# --- Creating a rule with delivery_channel=webhook --------------------------


async def _make_honeypot(db_session_factory, *, name: str = "acme-honey1"):
    company = await create_company(db_session_factory)
    async with db_session_factory() as db:
        honeypot = Honeypot(companies=[await db.get(Company, company.id)], name=name)
        db.add(honeypot)
        await db.commit()
        return honeypot.id


async def test_creating_a_webhook_rule_persists_channel_and_url(client, db_session_factory):
    honeypot_id = await _make_honeypot(db_session_factory)
    form = await client.get("/account/notifications")
    csrf_token = _csrf_from(form)

    response = await client.post(
        "/account/notifications",
        data={
            "csrf_token": csrf_token,
            "name": "Webhook rule",
            "scope": "honeypot",
            "honeypot_ids": str(honeypot_id),
            "delivery_channel": "webhook",
            "webhook_url": "https://93.184.216.34/hook",
            "notify_on_alert": "on",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303

    async with db_session_factory() as db:
        rule = (await db.execute(select(NotificationRule))).scalar_one()
        assert rule.delivery_channel == NotificationChannel.WEBHOOK
        assert rule.webhook_url == "https://93.184.216.34/hook"


async def test_creating_a_webhook_rule_with_an_unsafe_url_is_rejected(client, db_session_factory):
    honeypot_id = await _make_honeypot(db_session_factory)
    form = await client.get("/account/notifications")
    csrf_token = _csrf_from(form)

    response = await client.post(
        "/account/notifications",
        data={
            "csrf_token": csrf_token,
            "name": "Bad webhook rule",
            "scope": "honeypot",
            "honeypot_ids": str(honeypot_id),
            "delivery_channel": "webhook",
            "webhook_url": "http://127.0.0.1/hook",
            "notify_on_alert": "on",
        },
        follow_redirects=False,
    )
    assert response.status_code == 200
    assert "non-public address" in response.text

    async with db_session_factory() as db:
        assert (await db.execute(select(NotificationRule))).scalar_one_or_none() is None


# --- "Send test" -------------------------------------------------------------


async def test_send_test_notification_logs_a_test_entry(client, db_session_factory, monkeypatch):
    honeypot_id = await _make_honeypot(db_session_factory)

    sent: list[tuple[str, str]] = []

    def fake_send_email(app_settings, *, to_address, subject, body, html=None, high_priority=False):
        sent.append((to_address, subject))

    monkeypatch.setattr("app.services.notifications.send_email", fake_send_email)

    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().first()
        assert user is not None
        user.email = "me@example.com"
        honeypot = await db.get(Honeypot, honeypot_id)
        assert honeypot is not None
        rule = NotificationRule(
            user_id=user.id,
            name="Test me",
            scope=NotificationScope.HONEYPOT,
            honeypots=[honeypot],
            delivery_channel=NotificationChannel.EMAIL,
            notify_on_alert=True,
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id

    form = await client.get("/account/notifications")
    csrf_token = _csrf_from(form)
    response = await client.post(
        f"/account/notifications/{rule_id}/test",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "test_sent=1" in response.headers["location"]
    assert sent, "expected send_email to have been called"

    async with db_session_factory() as db:
        entry = (await db.execute(select(NotificationLog))).scalar_one()
        assert entry.is_test is True
        assert entry.success is True
        assert entry.channel == NotificationChannel.EMAIL


async def test_send_test_notification_body_matches_the_rule_owners_language(
    client, db_session_factory, monkeypatch
):
    """Regression test: the fixed "this is a test notification" sentence
    used to be hardcoded in English regardless of the rule owner's own
    language, so a Czech-speaking user's test send came back part Czech
    (the rendered alert template) and part English (this sentence)."""
    honeypot_id = await _make_honeypot(db_session_factory)

    sent_bodies: list[str] = []

    def fake_send_email(app_settings, *, to_address, subject, body, html=None, high_priority=False):
        sent_bodies.append(body)

    monkeypatch.setattr("app.services.notifications.send_email", fake_send_email)

    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().first()
        assert user is not None
        user.email = "me@example.com"
        user.locale = "cs"
        honeypot = await db.get(Honeypot, honeypot_id)
        assert honeypot is not None
        rule = NotificationRule(
            user_id=user.id,
            name="Test me in Czech",
            scope=NotificationScope.HONEYPOT,
            honeypots=[honeypot],
            delivery_channel=NotificationChannel.EMAIL,
            notify_on_alert=True,
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id

    form = await client.get("/account/notifications")
    csrf_token = _csrf_from(form)
    response = await client.post(
        f"/account/notifications/{rule_id}/test",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert sent_bodies, "expected send_email to have been called"
    assert "This is a test notification" not in sent_bodies[0]
    assert "Toto je testovací notifikace" in sent_bodies[0]


async def test_send_test_for_company_scoped_rule_uses_a_real_honeypot_in_scope(
    client, db_session_factory, monkeypatch
):
    company = await create_company(db_session_factory, name="Zeta Co")
    honeypot_id = await _make_honeypot(db_session_factory, name="zeta-honey")
    async with db_session_factory() as db:
        h = await db.get(Honeypot, honeypot_id)
        assert h is not None
        c = await db.get(Company, company.id)
        assert c is not None
        h.companies = [c]
        user = (await db.execute(select(User))).scalars().first()
        assert user is not None
        user.email = "me@example.com"
        rule = NotificationRule(
            user_id=user.id,
            name="Company test",
            scope=NotificationScope.COMPANY,
            companies=[c],
            delivery_channel=NotificationChannel.EMAIL,
            notify_on_alert=True,
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id

    sent: list[str] = []
    monkeypatch.setattr(
        "app.services.notifications.send_email",
        lambda app_settings, *, to_address, subject, body: sent.append(to_address),
    )

    form = await client.get("/account/notifications")
    csrf_token = _csrf_from(form)
    response = await client.post(
        f"/account/notifications/{rule_id}/test",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "test_sent=1" in response.headers["location"]
    assert sent == ["me@example.com"]


async def test_send_test_for_another_users_rule_404s(client, login_as, db_session_factory):
    company = await create_company(db_session_factory)
    owner, _ = await _create_user(db_session_factory, username="rule-owner-2")
    async with db_session_factory() as db:
        rule = NotificationRule(
            user_id=owner.id,
            name="Not yours",
            scope=NotificationScope.COMPANY,
            companies=[await db.get(Company, company.id)],
            notify_on_alert=True,
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id

    await login_as(client, company_id=company.id, access_level=AccessLevel.READ)
    form = await client.get("/account/notifications")
    csrf_token = _csrf_from(form)
    response = await client.post(
        f"/account/notifications/{rule_id}/test", data={"csrf_token": csrf_token}
    )
    assert response.status_code == 404


# --- History -----------------------------------------------------------------


async def test_history_page_only_shows_the_current_users_own_entries(client, db_session_factory):
    honeypot_id = await _make_honeypot(db_session_factory)
    async with db_session_factory() as db:
        other_user = User(
            username="other-user", auth_provider=AuthProvider.LOCAL, is_active=True
        )
        db.add(other_user)
        await db.flush()
        db.add(
            NotificationLog(
                user_id=other_user.id,
                honeypot_id=honeypot_id,
                honeypot_name="acme-honey1",
                kind=NotificationKind.TEST,
                channel=NotificationChannel.EMAIL,
                target="other@example.com",
                success=True,
                is_test=True,
            )
        )
        await db.commit()

    response = await client.get("/account/notifications/history")
    assert response.status_code == 200
    assert "other@example.com" not in response.text
    assert "No notifications have been sent yet." in response.text


# --- Retention purge -----------------------------------------------------


async def test_purge_old_notification_logs_respects_retention_days(
    db_session_factory, monkeypatch
):
    from app.tasks.jobs import _purge_old_notification_logs

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    async with db_session_factory() as db:
        user = User(username="log-owner", auth_provider=AuthProvider.LOCAL, is_active=True)
        db.add(user)
        await db.flush()

        old_entry = NotificationLog(
            user_id=user.id,
            kind=NotificationKind.TEST,
            channel=NotificationChannel.EMAIL,
            target="old@example.com",
            success=True,
            is_test=True,
        )
        db.add(old_entry)
        await db.flush()
        old_entry.created_at = datetime.now(UTC) - timedelta(days=200)

        db.add(
            NotificationLog(
                user_id=user.id,
                kind=NotificationKind.TEST,
                channel=NotificationChannel.EMAIL,
                target="recent@example.com",
                success=True,
                is_test=True,
            )
        )
        app_settings = await get_or_create_app_settings(db)
        app_settings.notification_log_retention_days = 90
        await db.commit()

    await _purge_old_notification_logs()

    async with db_session_factory() as db:
        remaining = (await db.execute(select(NotificationLog.target))).scalars().all()
        assert remaining == ["recent@example.com"]


async def test_purge_old_notification_logs_is_a_noop_when_retention_unset(
    db_session_factory, monkeypatch
):
    from app.tasks.jobs import _purge_old_notification_logs

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    async with db_session_factory() as db:
        user = User(username="log-owner2", auth_provider=AuthProvider.LOCAL, is_active=True)
        db.add(user)
        await db.flush()
        entry = NotificationLog(
            user_id=user.id,
            kind=NotificationKind.TEST,
            channel=NotificationChannel.EMAIL,
            target="forever@example.com",
            success=True,
            is_test=True,
        )
        db.add(entry)
        await db.flush()
        entry.created_at = datetime.now(UTC) - timedelta(days=2000)
        app_settings = await get_or_create_app_settings(db)
        app_settings.notification_log_retention_days = None
        await db.commit()

    await _purge_old_notification_logs()

    async with db_session_factory() as db:
        remaining = (await db.execute(select(NotificationLog.target))).scalars().all()
        assert remaining == ["forever@example.com"]


def test_redact_url_keeps_only_where_a_webhook_goes():
    from app.services.webhook import redact_url

    assert redact_url("https://discord.com/api/webhooks/1/secret") == "https://discord.com/…"
    assert redact_url("https://hooks.example.com:8443/x?token=t") == "https://hooks.example.com:8443/…"
    assert redact_url("https://hooks.example.com") == "https://hooks.example.com"
    assert redact_url("https://[::1/broken") == "…"
    assert redact_url("not a url") == "…"


async def test_a_webhook_send_is_logged_without_its_secret_path(
    client, db_session_factory, monkeypatch
):
    honeypot_id = await _make_honeypot(db_session_factory)
    secret_url = "https://hooks.example.com/services/T000/B000/very-secret"

    def failing_webhook(url, payload):
        raise RuntimeError(f"upstream refused {url}")

    monkeypatch.setattr("app.services.notifications.send_webhook", failing_webhook)
    monkeypatch.setattr("app.web.routes.notifications.validate_webhook_url", lambda url: None)

    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().first()
        assert user is not None
        honeypot = await db.get(Honeypot, honeypot_id)
        assert honeypot is not None
        rule = NotificationRule(
            user_id=user.id,
            name="Hook",
            scope=NotificationScope.HONEYPOT,
            honeypots=[honeypot],
            delivery_channel=NotificationChannel.WEBHOOK,
            webhook_url=secret_url,
            notify_on_alert=True,
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id

    form = await client.get("/account/notifications")
    await client.post(
        f"/account/notifications/{rule_id}/test",
        data={"csrf_token": _csrf_from(form)},
        follow_redirects=False,
    )

    async with db_session_factory() as db:
        entry = (await db.execute(select(NotificationLog))).scalar_one()
    assert entry.target == "https://hooks.example.com/…"
    assert entry.error is not None and "very-secret" not in entry.error


# --- post_public_url: ways around the SSRF guard ----------------------------


@pytest.mark.parametrize(
    "address",
    [
        "100.64.1.2",  # NetBird's own range: neither private nor public
        "[::ffff:10.0.0.1]",
        "[64:ff9b::a9fe:a9fe]",  # 169.254.169.254 behind NAT64
        "[fd00::1]",
        "224.0.0.1",
        "0.0.0.0",  # noqa: S104 - refused, not bound to
    ],
)
def test_addresses_that_only_look_public_are_refused(address):
    with pytest.raises(UnsafeWebhookTargetError):
        validate_webhook_url(f"http://{address}/hook")


def _public_network(monkeypatch, answer, addresses=("93.184.216.34",)):
    """No network: `hook.example` resolves to `addresses`, and `answer`
    handles what is sent. Returns the requests."""
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return answer(request)

    real_client = httpx2.Client
    monkeypatch.setattr(
        "app.services.webhook.httpx2.Client",
        lambda **kwargs: real_client(transport=httpx2.MockTransport(handler), **kwargs),
    )
    monkeypatch.setattr(webhook, "getproxies", dict)
    monkeypatch.setattr(
        "app.services.webhook.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(0, 0, 0, "", (address, 0)) for address in addresses],
    )
    return requests


def test_a_webhook_does_not_follow_a_redirect_inside(monkeypatch):
    requests = _public_network(
        monkeypatch,
        lambda _request: httpx2.Response(302, headers={"Location": "http://127.0.0.1:6379/"}),
    )
    with pytest.raises(webhook.WebhookRefusedError, match="HTTP 302"):
        webhook.send_webhook("https://hook.example/x", {"a": 1})
    assert len(requests) == 1


def test_a_webhook_connects_to_the_address_that_was_checked(monkeypatch):
    requests = _public_network(monkeypatch, lambda _request: httpx2.Response(204))
    webhook.send_webhook("https://hook.example:8443/x?y=1", {"a": 1})
    (request,) = requests
    assert str(request.url) == "https://93.184.216.34:8443/x?y=1"
    assert request.headers["host"] == "hook.example:8443"
    assert request.extensions["sni_hostname"] == "hook.example"
    assert request.content == b'{"a":1}'


def test_a_webhook_tries_the_next_address_when_one_does_not_answer(monkeypatch):
    def answer(request: httpx2.Request) -> httpx2.Response:
        if request.url.host != "93.184.216.34":
            raise httpx2.ConnectError("unreachable")
        return httpx2.Response(200)

    requests = _public_network(
        monkeypatch, answer, addresses=("2606:2800:220:1::1", "93.184.216.34")
    )
    webhook.send_webhook("https://hook.example/x", {})
    assert len(requests) == 2


async def test_sending_by_hand_is_limited(client, db_session_factory, monkeypatch):
    honeypot_id = await _make_honeypot(db_session_factory)
    async with db_session_factory() as db:
        user = (await db.execute(select(User))).scalars().first()
        rule = NotificationRule(
            user_id=user.id,
            name="By hand",
            scope=NotificationScope.HONEYPOT,
            honeypots=[await db.get(Honeypot, honeypot_id)],
            delivery_channel=NotificationChannel.WEBHOOK,
            webhook_url="https://93.184.216.34/hook",
        )
        db.add(rule)
        await db.commit()
        rule_id = rule.id
    sent: list[object] = []
    monkeypatch.setattr(
        "app.services.notifications.send_webhook", lambda _url, payload: sent.append(payload)
    )
    csrf = _csrf_from(await client.get("/account/notifications"))
    for _ in range(SENDS_BY_HAND + 1):
        response = await client.post(
            f"/account/notifications/{rule_id}/test", data={"csrf_token": csrf}
        )
    assert len(sent) == SENDS_BY_HAND
    assert "Too many messages sent by hand" in (await client.get(response.headers["location"])).text
