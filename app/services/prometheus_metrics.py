"""The fleet's current state as Prometheus metrics (text exposition format
0.0.4) — `GET /api/v1/metrics`. Ported from debcontrol, with what matters
for honeypots added: events, how old the last look into the OpenCanary log
is, failed SSH connections and the length of the job queue.

Everything comes from what is already stored; scraping opens no SSH
connection and costs a fixed number of queries whatever the fleet size.

Label values are escaped the way the format requires. Honeypot names are
labels, so a scrape shows exactly the honeypots its token's account may see
and nothing about the others.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

from app.core.version import APP_VERSION
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_monitoring_sample import HoneypotMonitoringSample
from app.services.honeypot_status import as_aware_utc, is_online

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_Value = float | int | bool


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _number(value: _Value) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    return repr(value) if isinstance(value, float) else str(value)


def _unix(value: datetime | None) -> int | None:
    return None if value is None else int(as_aware_utc(value).timestamp())


@dataclass
class _Metric:
    name: str
    help: str
    kind: str = "gauge"
    samples: list[tuple[dict[str, str], _Value]] = field(default_factory=list)

    def add(self, labels: dict[str, str], value: _Value | None) -> None:
        if value is not None:
            self.samples.append((labels, value))

    def render(self) -> Iterable[str]:
        if not self.samples:
            return
        yield f"# HELP {self.name} {self.help}"
        yield f"# TYPE {self.name} {self.kind}"
        for labels, value in self.samples:
            text = ",".join(f'{key}="{_escape(val)}"' for key, val in labels.items())
            yield f"{self.name}{{{text}}} {_number(value)}" if text else (
                f"{self.name} {_number(value)}"
            )


@dataclass(frozen=True)
class HoneypotReading:
    honeypot: Honeypot
    # The names of its companies the account may see.
    companies: list[str]
    # Whether the account may see what only write access shows (updates).
    writable: bool
    sample: HoneypotMonitoringSample | None
    events_24h: int
    ssh_failures: int | None


def _fullest(filesystems: list[dict[str, object]] | None) -> tuple[str, float] | None:
    found = [
        (str(fs.get("mount") or ""), float(percent))
        for fs in filesystems or []
        if isinstance(percent := fs.get("use_percent"), int | float)
    ]
    return max(found, key=lambda one: one[1], default=None)


def _honeypot_metrics(readings: list[HoneypotReading]) -> list[_Metric]:
    p = "honeypotshelf_honeypot"
    up = _Metric(f"{p}_up", "1 if the honeypot answered its last SSH check.")
    reporting = _Metric(
        f"{p}_reporting", "1 if the honeypot's OpenCanary log was read recently."
    )
    polled = _Metric(
        f"{p}_event_poll_timestamp_seconds",
        "When the OpenCanary log was last read (Unix time); events are at most this old.",
    )
    opencanary = _Metric(
        f"{p}_opencanary_active", "1 if the OpenCanary service ran in the newest sample."
    )
    events = _Metric(f"{p}_events_24h", "Events in the last 24 hours, without ignored sources.")
    failures = _Metric(
        f"{p}_ssh_failures_total", "SSH connections to the honeypot that failed.", "counter"
    )
    cpu = _Metric(f"{p}_cpu_percent", "CPU use in the newest monitoring sample.")
    ram = _Metric(f"{p}_memory_percent", "RAM use in the newest sample.")
    load = _Metric(f"{p}_load1", "1-minute load average in the newest sample.")
    disk = _Metric(f"{p}_disk_percent", "Use of the fullest filesystem in the newest sample.")
    failed = _Metric(f"{p}_failed_units", "systemd units in the failed state.")
    sampled = _Metric(
        f"{p}_sample_timestamp_seconds",
        "When the newest monitoring sample was taken (Unix time).",
    )
    uptime = _Metric(f"{p}_uptime_seconds", "Uptime at the last facts refresh.")
    updates = _Metric(f"{p}_pending_updates", "Pending apt updates.")
    security = _Metric(f"{p}_pending_security_updates", "Pending apt security updates.")
    reboot = _Metric(f"{p}_reboot_required", "1 if the honeypot needs a reboot.")
    for one in readings:
        honeypot, sample = one.honeypot, one.sample
        # The id too: nothing stops two honeypots from sharing a name, and
        # Prometheus drops a series it has already seen.
        labels = {
            "id": str(honeypot.id),
            "honeypot": honeypot.name,
            "company": ", ".join(sorted(one.companies)),
        }
        up.add(labels, honeypot.is_reachable)
        reporting.add(labels, is_online(honeypot.last_seen_at))
        polled.add(labels, _unix(honeypot.opencanary_log_polled_at))
        events.add(labels, one.events_24h)
        failures.add(labels, one.ssh_failures)
        uptime.add(labels, honeypot.uptime_seconds)
        if one.writable:
            updates.add(labels, honeypot.upgradable_count)
            security.add(labels, honeypot.security_upgradable_count)
            reboot.add(labels, honeypot.reboot_required)
        if sample is None:
            continue
        opencanary.add(labels, sample.opencanary_active)
        cpu.add(labels, sample.cpu_percent)
        if sample.ram_total_bytes and sample.ram_used_bytes is not None:
            ram.add(labels, round(100 * sample.ram_used_bytes / sample.ram_total_bytes, 2))
        load.add(labels, sample.load1)
        fullest = _fullest(sample.filesystems)
        if fullest is not None:
            disk.add({**labels, "mount": fullest[0]}, fullest[1])
        failed.add(labels, sample.failed_services_count)
        sampled.add(labels, _unix(sample.sampled_at))
    return [
        up, reporting, polled, opencanary, events, failures, cpu, ram, load, disk, failed,
        sampled, uptime, updates, security, reboot,
    ]


def render(readings: list[HoneypotReading], *, queue_length: int | None) -> str:
    """`queue_length` is about the whole installation: None leaves it out."""
    info = _Metric("honeypotshelf_info", "The Honeypot Shelf instance answering this scrape.")
    info.add({"version": APP_VERSION}, 1)
    total = _Metric("honeypotshelf_honeypots", "Honeypots this token's account can see.")
    total.add({}, len(readings))
    queue = _Metric(
        "honeypotshelf_queue_length", "Background jobs waiting for a free worker."
    )
    queue.add({}, queue_length)

    lines: list[str] = []
    for metric in [info, total, queue, *_honeypot_metrics(readings)]:
        lines.extend(metric.render())
    return "\n".join(lines) + "\n"


def failures_of(counts: Mapping[str, str] | None, honeypot_id: uuid.UUID) -> int | None:
    """None when Redis did not answer: no number is better than a zero."""
    return None if counts is None else int(counts.get(str(honeypot_id), 0))
