"""What each page may read from the database with 300 honeypots.

Nothing here measures time, which differs from one CI runner to the next.
Counted are the queries a page makes and how much stored JSON it has to
parse: what makes a page slow with many honeypots, and what nobody notices
with five on their desk.

A page over its budget most likely asks the database once per honeypot, or
loads whole honeypots for a list (`app.db.honeypot_columns`). Raise a
budget only when the page has to read more. A new page over many honeypots
belongs here too.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event

from app.db.models.company import Company
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.honeypot_event import HoneypotEvent

HONEYPOTS = 300
COMPANIES = 6


@dataclass
class Read:
    queries: int = 0
    json_bytes: int = 0


@dataclass(frozen=True)
class Budget:
    queries: int
    json_kb: int = 10


# About a third above what each page needed when it was measured.
BUDGETS: dict[str, Budget] = {
    "/dashboard": Budget(26, 60),
    "/honeypots": Budget(14, 40),
    "/honeypots/hardware": Budget(12),
    "/honeypots/inventory.csv": Budget(16),
    "/companies": Budget(9),
    "/companies/all": Budget(11),
    "/companies/{company_id}": Budget(22),
    "/events": Budget(14, 60),
    "/events/attackers": Budget(14),
    "/map": Budget(13),
    "/scheduling": Budget(8),
    "/scheduling/new": Budget(8),
    "/scheduling/calendar": Budget(9),
    "/scheduling/maintenance/new": Budget(14),
    "/opencanary-templates": Budget(13),
    "/account/notifications": Budget(14),
    "/account/notifications/reports/new": Budget(11),
    "/search?q=honey": Budget(12),
}


@contextmanager
def _counting(db_session_factory: Any) -> Iterator[Read]:
    engine = db_session_factory.kw["bind"].sync_engine
    read = Read()

    def count_query(*_args: Any) -> None:
        read.queries += 1

    def count_json(text: str) -> Any:
        read.json_bytes += len(text)
        return json.loads(text)

    before = engine.dialect._json_deserializer
    engine.dialect._json_deserializer = count_json
    # Compiled queries keep the deserializer they were first run with.
    engine.clear_compiled_cache()
    engine.dialect._type_memos.clear()
    event.listen(engine, "before_cursor_execute", count_query)
    try:
        yield read
    finally:
        event.remove(engine, "before_cursor_execute", count_query)
        engine.dialect._json_deserializer = before
        engine.clear_compiled_cache()
        engine.dialect._type_memos.clear()


async def _seed(db_session_factory: Any) -> str:
    now = datetime.now(UTC)
    packages = [
        {"name": f"libpackage{n}", "current_version": "1.2.3-4", "new_version": "1.2.3-5"}
        for n in range(40)
    ]
    async with db_session_factory() as db:
        companies = [Company(name=f"Company {n}") for n in range(COMPANIES)]
        db.add_all(companies)
        for number in range(HONEYPOTS):
            db.add(
                Honeypot(
                    name=f"honey{number:03}",
                    ip_address=f"10.1.{number // 250}.{number % 250 + 1}",
                    port=22,
                    username="honeypotshelf",
                    auth_method=AuthMethod.SSH_KEY,
                    host_key_fingerprint="SHA256:x",
                    is_reachable=number % 9 != 0,
                    last_seen_at=now,
                    companies=[companies[number % COMPANIES]],
                    upgradable_count=len(packages),
                    apt_upgradable_packages=packages,
                    disks=[{"name": f"sd{n}", "size_bytes": 10**9} for n in "abcd"],
                    filesystems=[{"mount": f"/srv/{n}", "use_percent": 50} for n in range(6)],
                    runbook="How to get there. " * 100,
                    events=[
                        HoneypotEvent(
                            event_type="4002",
                            occurred_at=now - timedelta(minutes=number),
                            src_ip=f"203.0.113.{number % 250 + 1}",
                            raw={"logtype": 4002},
                            source="ssh_poll",
                        )
                    ],
                )
            )
        await db.commit()
        return str(companies[0].id)


async def test_pages_stay_light_with_300_honeypots(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    company_id = await _seed(db_session_factory)
    await login_as(client, is_superadmin=True)
    over: list[str] = []
    for path, budget in BUDGETS.items():
        with _counting(db_session_factory) as read:
            response = await client.get(path.format(company_id=company_id))
        assert response.status_code == 200, path
        for what, used, allowed in (
            ("queries", read.queries, budget.queries),
            ("kB of JSON", read.json_bytes // 1024, budget.json_kb),
        ):
            if used > allowed:
                over.append(f"{path}: {used} {what}, the budget is {allowed}")
    assert not over, "\n".join(over)
