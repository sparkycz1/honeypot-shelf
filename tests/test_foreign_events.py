"""`app.services.foreign_events`: Cowrie and Dionaea log lines as events.
The lines are what the two write (`cowrie.json`, Dionaea's `log_json`)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from app.db.models.honeypot import Honeypot
from app.i18n import get_locale, translate
from app.services import event_severity, foreign_events
from app.services.event_search import reported_fields
from app.services.honeypot_events import build_foreign_event
from app.services.opencanary_logtypes import (
    alert_logtypes,
    localized_logtype_label,
    logtype_label,
)

COWRIE_LOGIN: dict[str, Any] = {
    "eventid": "cowrie.login.failed",
    "username": "root",
    "password": "123456",
    "message": "login attempt [root/123456] failed",
    "sensor": "honey1",
    "uuid": "3c1b",
    "timestamp": "2026-12-01T10:20:30.123456Z",
    "src_ip": "203.0.113.7",
    "session": "abc123",
}


def _dionaea(kind: str, service: str, transport: str = "tcp", **more: Any) -> dict[str, Any]:
    return {
        "connection": {"protocol": service, "transport": transport, "type": kind},
        "dst_ip": "192.0.2.10",
        "dst_port": 21,
        "src_hostname": "",
        "src_ip": "::ffff:203.0.113.7",
        "src_port": 40000,
        "timestamp": "2026-12-01T10:20:30.123456",
        **more,
    }


def test_a_cowrie_line_keeps_its_own_type_and_the_whole_line() -> None:
    event = build_foreign_event(Honeypot(mode="cowrie"), COWRIE_LOGIN)
    assert event.event_type == "cowrie.login.failed"
    assert event.occurred_at == datetime(2026, 12, 1, 10, 20, 30, 123456, tzinfo=UTC)
    assert (event.src_ip, event.src_port, event.dst_port) == ("203.0.113.7", None, None)
    assert event.raw == COWRIE_LOGIN
    fields = dict(reported_fields(event))
    assert fields["username"] == "root" and fields["password"] == "123456"
    assert "timestamp" not in fields and "eventid" not in fields


def test_where_an_attacker_forwards_to_is_not_the_port_of_the_honeypot() -> None:
    line = {
        "eventid": "cowrie.direct-tcpip.request",
        "dst_ip": "198.51.100.1",
        "dst_port": 25,
        "src_port": 5556,
    }
    event = build_foreign_event(Honeypot(mode="cowrie"), line)
    assert event.dst_port is None
    assert dict(reported_fields(event))["dst_port"] == "25"


@pytest.mark.parametrize(
    ("line", "event_type", "src_ip"),
    [
        (_dionaea("accept", "httpd"), "dionaea.connection.httpd", "203.0.113.7"),
        (_dionaea("accept", "SipSession", "udp"), "dionaea.connection.sipsession", "203.0.113.7"),
        # An incoming UDP "connection" is one Dionaea connected back.
        (_dionaea("connect", "TftpServerHandler", "udp"),
         "dionaea.connection.tftpserverhandler", "203.0.113.7"),
        (_dionaea("accept", "ftpd", credentials=[{"username": "a", "password": "b"}]),
         "dionaea.login.ftpd", "203.0.113.7"),
        (_dionaea("reject", "pcap"), "dionaea.rejected", "203.0.113.7"),
        # Its own connections: whom it asks is no attacker.
        (_dionaea("connect", "httpd"), "dionaea.outgoing", None),
        (_dionaea("listen", "ftpdatalisten"), "dionaea.listen", None),
        ({}, "dionaea.connection.unknown", None),
    ],
)
def test_a_dionaea_line_gets_a_type(
    line: dict[str, Any], event_type: str, src_ip: str | None
) -> None:
    event = build_foreign_event(Honeypot(mode="dionaea"), line)
    assert (event.event_type, event.src_ip) == (event_type, src_ip)
    if line:
        # Dionaea names no time zone; it is UTC.
        assert event.occurred_at == datetime(2026, 12, 1, 10, 20, 30, 123456, tzinfo=UTC)


def test_credentials_are_found_in_every_shape() -> None:
    pairs = [("root", "x"), ("admin", "y")]
    listed = {"credentials": [{"username": u, "password": p} for u, p in pairs]}
    flat = {"credentials": {"username": ["root", "admin"], "password": ["x", "y"]}}
    for line in (listed, flat):
        assert foreign_events.credentials("dionaea.login.mysqld", line) == pairs
    assert foreign_events.credentials("cowrie.login.failed", COWRIE_LOGIN) == [("root", "123456")]
    # A key is no password.
    assert foreign_events.credentials("cowrie.login.failed", {"username": "root"}) == []
    assert foreign_events.credentials("cowrie.command.input", {"password": "x"}) == []


def test_every_type_has_a_label_a_severity_and_can_be_chosen_for_notifications() -> None:
    czech = get_locale("cs")
    for event_type in foreign_events.EVENT_TYPES:
        name = "Cowrie: " if event_type.startswith("cowrie.") else "Dionaea: "
        assert logtype_label(event_type).startswith(name)
        assert localized_logtype_label(lambda key: translate(czech, key), event_type).startswith(
            name
        )
    assert set(foreign_events.EVENT_TYPES) <= set(alert_logtypes())
    assert set(foreign_events.EVENT_TYPES) >= (
        foreign_events.LOGIN_TYPES | foreign_events.SPOOFABLE_TYPES
    )
    assert foreign_events.LOGIN_TYPES <= event_severity.LOGIN_TYPES
    assert foreign_events.SPOOFABLE_TYPES <= event_severity.SPOOFABLE_TYPES
    # One from a newer release is shown as it is.
    assert logtype_label("cowrie.something.new") == "cowrie.something.new"
