"""Live log viewing for a managed honeypot — the Logs tab. No persistence:
every view is a fresh, read-only SSH round trip (like the interactive
terminal, just non-interactive and scoped to one command), never stored
anywhere in this app's own DB.

Gated behind write access (see `app.web.routes.honeypots`'s
`_honeypot_tabs`/the Logs routes), not just being logged in the way every
other read-only tab is — reading journal/log-file content is a materially
different trust level than "here's the CPU count," even though it needs no
root: journal output routinely includes auth attempts, cron output, and
application errors that can carry secrets. Same tier as the interactive
terminal, which could already read any of this directly.

The "view an arbitrary file" half is restricted to `LOG_FILE_ALLOWED_PATHS`
(`Settings.log_file_allowed_path_list`) — a UX/scope guardrail for an
account that already has write access (who could read the same file
directly in the terminal anyway), not a hard security boundary against
that account itself; see that setting's own docstring in
`app.core.config`.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from typing import Any

from app.core.config import get_settings
from app.db.models.honeypot import Honeypot
from app.ssh.client import open_connection

DEFAULT_LINE_LIMIT = 200
MAX_LINE_LIMIT = 5000

# The legacy default — every honeypot's own `opencanary_log_path` column
# (app.db.models.honeypot) is what the Logs tab's "Honeypot logs"
# shortcut and the Activity tab's poll actually use now (set per-device by
# Initialize/facts gathering — see app.ssh.platform_detect and
# app.ssh.initialize's TMPFS_PATH/PERSISTENT_LOG_PATH); this constant only
# still matters as `app.ssh.canary_activity.poll_log`'s own fallback
# default when a caller doesn't pass `path=` explicitly. Must be inside
# `LOG_FILE_ALLOWED_PATHS` (the default includes both `/mnt/tmpfs` and
# `/var/log`) for the shortcut to actually work either way.
HONEYPOT_LOG_PATH = "/mnt/tmpfs/opencanary.log"


class LogAccessError(Exception):
    """A requested file path isn't inside an allowed prefix — never sent to
    the honeypot at all."""


def is_path_allowed(path: str, allowed_prefixes: list[str]) -> bool:
    """True if `path` is an absolute path under one of `allowed_prefixes`
    (each already normalized with no trailing slash — see
    `Settings.log_file_allowed_path_list`). A `..` segment anywhere in the
    path is rejected outright, before the prefix check even runs — without
    that, a textually-prefixed-but-escaping path like
    "/var/log/../../etc/shadow" would pass a naive `startswith` check."""
    if not path.startswith("/"):
        return False
    if ".." in path.split("/"):
        return False
    return any(path == prefix or path.startswith(f"{prefix}/") for prefix in allowed_prefixes)


def _may_read(path: str, own_log: str) -> bool:
    """`LOG_FILE_ALLOWED_PATHS`, and the honeypot's own log wherever it is:
    Cowrie and Dionaea keep theirs outside `/var/log`. Whoever may set that
    path also has the Terminal, with the same account and no more rights."""
    allowed = get_settings().log_file_allowed_path_list
    return is_path_allowed(path, allowed) or (
        path == own_log and is_path_allowed(path, [own_log])
    )


def _clamp_lines(lines: int) -> int:
    return max(1, min(lines, MAX_LINE_LIMIT))


# journalctl's own priority names, most to least severe; `-p <name>` shows
# that level and everything more severe.
JOURNAL_PRIORITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")


def normalize_priority(priority: str) -> str:
    """A known `JOURNAL_PRIORITIES` name, or "" (no priority filter)."""
    value = priority.strip().lower()
    return value if value in JOURNAL_PRIORITIES else ""


# A systemd unit name as `-u` accepts it (`nginx`, `nginx.service`,
# `getty@tty1.service`, `user@0.service`, `-.mount`, a glob like `ssh*`) —
# checked before it ever reaches the machine, on top of quoting it.
_UNIT_RE = re.compile(r"^[A-Za-z0-9@._:*\\-]{1,200}$")
# How many boots back the boot selector reaches (`-b 0` = this boot,
# `-b -1` = the one before, i.e. "what happened before the crash").
MAX_BOOT_OFFSET = 20


def normalize_unit(unit: str) -> str:
    """A plausible systemd unit name/glob, or "" (no unit filter)."""
    value = unit.strip()
    return value if _UNIT_RE.match(value) else ""


def normalize_boot(boot: str) -> str:
    """"0" (this boot) or "-1".."-20" (earlier boots), or "" (every boot the
    journal still has)."""
    value = boot.strip()
    try:
        offset = int(value)
    except ValueError:
        return ""
    return str(offset) if -MAX_BOOT_OFFSET <= offset <= 0 else ""


# Only the fields the Logs tab shows or the "hide this app's own
# sessions" filter needs — a full `-o json` entry is several times larger.
JOURNAL_FIELDS = (
    "MESSAGE",
    "PRIORITY",
    "SYSLOG_IDENTIFIER",
    "_COMM",
    "_PID",
    "_HOSTNAME",
    "SESSION_ID",
    "LEADER",
    "UNIT",
    "USER_UNIT",
    "_SYSTEMD_UNIT",
    "_SYSTEMD_USER_UNIT",
    "_UID",
)
# First line of a structured journal read: this account's uid and the
# address it connected from (`$SSH_CONNECTION`'s first field), as the
# machine itself sees them — what `filter_own_sessions` matches against.
SELF_MARKER = "@@SELF"


def build_journal_command(
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    structured: bool = False,
) -> str:
    """`journalctl` — no root needed to read the system journal on a
    default Debian/Ubuntu install (the invoking user just needs to be in
    the `systemd-journal`/`adm` group, or the journal to be world-readable,
    both the common case). `-g`/`--since`/`--until` are journalctl's own
    filters, applied server-side rather than piping through `grep`
    ourselves — journalctl's `--since`/`--until` understand a much richer
    set of time expressions ("yesterday", "-1h", ...) than this app would
    otherwise have to parse. `unit` is `-u` (one service), `boot` is `-b`
    (0 = this boot, -1 = the previous one).

    `structured` asks for `-o json` (just `JOURNAL_FIELDS`) behind a
    `SELF_MARKER` line — parsed by `parse_journal_json` — so the Logs tab
    can color each entry by its real priority and hide this app's own
    logins."""
    parts = ["journalctl", "--no-pager", "-n", str(_clamp_lines(lines))]
    if normalize_priority(priority):
        parts += ["-p", normalize_priority(priority)]
    if normalize_unit(unit):
        parts += ["-u", shlex.quote(normalize_unit(unit))]
    if normalize_boot(boot):
        parts += ["-b", normalize_boot(boot)]
    if search.strip():
        parts += ["-g", shlex.quote(search.strip())]
    if since.strip():
        parts += ["--since", shlex.quote(since.strip())]
    if until.strip():
        parts += ["--until", shlex.quote(until.strip())]
    if not structured:
        return " ".join(parts)
    parts += ["-o", "json", f"--output-fields={','.join(JOURNAL_FIELDS)}"]
    return f'echo "{SELF_MARKER} $(id -u) ${{SSH_CONNECTION%% *}}"; ' + " ".join(parts)


@dataclass(frozen=True)
class JournalEntry:
    """One journal entry, trimmed to what the Logs tab needs."""

    timestamp_us: int | None
    hostname: str
    identifier: str
    pid: str
    message: str
    # 0 (emerg) .. 7 (debug); None when the entry carries none.
    priority: int | None
    fields: dict[str, str]


def _field_text(value: Any) -> str:
    """journald's JSON: a string, a list of byte values (non-UTF-8 data) or
    a list of those (a field repeated in one entry)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        if all(isinstance(v, int) for v in value):
            return bytes(v & 0xFF for v in value).decode(errors="replace")
        return " ".join(_field_text(v) for v in value)
    return str(value)


def parse_journal_json(raw: str) -> tuple[list[JournalEntry], str | None, str | None]:
    """`(entries, own_uid, own_address)` from `build_journal_command(...,
    structured=True)`'s output. A line that isn't valid JSON is skipped —
    never fails the whole view."""
    entries: list[JournalEntry] = []
    own_uid: str | None = None
    own_address: str | None = None
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith(SELF_MARKER):
            fields = line.split()
            own_uid = fields[1] if len(fields) > 1 else None
            own_address = fields[2] if len(fields) > 2 else None
            continue
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):  # RecursionError: absurdly nested JSON
            continue
        if not isinstance(data, dict):
            continue
        texts = {str(key): _field_text(value) for key, value in data.items()}
        priority_text = texts.get("PRIORITY", "")
        timestamp_text = texts.get("__REALTIME_TIMESTAMP", "")
        entries.append(
            JournalEntry(
                timestamp_us=int(timestamp_text) if timestamp_text.isdigit() else None,
                hostname=texts.get("_HOSTNAME", ""),
                identifier=texts.get("SYSLOG_IDENTIFIER") or texts.get("_COMM", ""),
                pid=texts.get("_PID", ""),
                message=texts.get("MESSAGE", ""),
                priority=int(priority_text) if priority_text.isdigit() else None,
                fields=texts,
            )
        )
    return entries, own_uid, own_address


_SSHD_IDENTIFIERS = frozenset({"sshd", "sshd-session"})


def filter_own_sessions(
    entries: list[JournalEntry],
    *,
    own_uid: str | None,
    own_address: str | None,
    username: str,
) -> tuple[list[JournalEntry], int]:
    """Drop the journal lines this app's own SSH logins cause —
    `(kept, hidden_count)`.

    Matched on journald's own structured fields, not on message text alone:

    - sshd lines of a connection *from this app's own address* (as the
      machine sees it, `$SSH_CONNECTION`), and every other line of the same
      sshd process (its PAM "session opened/closed", the disconnect);
    - logind's "New session N" whose session leader (`LEADER`) is one of
      those sshd processes, then every line about that session
      (`SESSION_ID`) — logind's "Session N logged out", systemd's
      `session-N.scope`;
    - the SSH account's own user manager (`user@UID.service`,
      `user-runtime-dir@UID.service` and what runs inside it) starting and
      stopping — this app's doing whenever it was that account's only
      session;
    - `sudo` run *by* a non-root SSH account (its scoped grants).

    Needs `own_address`; without it (no `$SSH_CONNECTION`) nothing is
    hidden rather than guessing."""
    if not own_address:
        return entries, 0
    own_pids: set[str] = set()
    for entry in entries:
        if entry.identifier in _SSHD_IDENTIFIERS and (
            f"from {own_address} " in f"{entry.message} "
            or f" {own_address} port " in entry.message
        ):
            own_pids.add(entry.pid)
    own_sessions = {
        entry.fields["SESSION_ID"]
        for entry in entries
        if entry.fields.get("SESSION_ID") and entry.fields.get("LEADER") in own_pids
    }
    scope_units = {f"session-{s}.scope" for s in own_sessions}
    own_units = (
        {f"user@{own_uid}.service", f"user-runtime-dir@{own_uid}.service"} if own_uid else set()
    )

    def is_own(entry: JournalEntry) -> bool:
        fields = entry.fields
        if entry.identifier in _SSHD_IDENTIFIERS and entry.pid in own_pids:
            return True
        if fields.get("SESSION_ID") and fields["SESSION_ID"] in own_sessions:
            return True
        units = {fields.get("UNIT", ""), fields.get("_SYSTEMD_UNIT", "")}
        if units & scope_units or units & own_units:
            return True
        if own_uid and fields.get("_SYSTEMD_USER_UNIT") and fields.get("_UID") == own_uid:
            return True
        if entry.identifier == "sudo" and username and username != "root":
            text = entry.message.strip()
            return text.startswith(f"{username} :") or f" by {username}(uid=" in text
        return False

    kept = [e for e in entries if not is_own(e)]
    return kept, len(entries) - len(kept)


def format_journal_entry(entry: JournalEntry, zone: tzinfo) -> str:
    """One entry the way `journalctl`'s default output prints it, with a
    full date: `2026-09-27 10:15:02 host ident[pid]: message`."""
    stamp = ""
    if entry.timestamp_us is not None:
        stamp = (
            datetime.fromtimestamp(entry.timestamp_us / 1_000_000, UTC)
            .astimezone(zone)
            .strftime("%Y-%m-%d %H:%M:%S")
        )
    source = f"{entry.identifier}[{entry.pid}]" if entry.pid else entry.identifier
    head = " ".join(part for part in (stamp, entry.hostname, f"{source}:") if part)
    return f"{head} {entry.message}"


def build_list_directory_command(path: str) -> str:
    """`ls -1p` — one name per line, a trailing `/` on directories (and
    nothing else appended to files), which is all the Logs tab's "browse"
    picker needs to tell the two apart and build the next link. Restricted
    to `LOG_FILE_ALLOWED_PATHS` the same way `view_file` is — see
    `list_directory` below."""
    return f"ls -1p -- {shlex.quote(path)} 2>/dev/null"


def parse_directory_listing(raw: str) -> list[tuple[str, bool]]:
    """`(name, is_dir)` pairs from `build_list_directory_command`'s output,
    hidden (dotfile) entries dropped — a log directory's own hidden files
    are never useful to browse to."""
    entries: list[tuple[str, bool]] = []
    for line in raw.splitlines():
        name = line.strip()
        if not name or name.startswith("."):
            continue
        is_dir = name.endswith("/")
        entries.append((name[:-1] if is_dir else name, is_dir))
    return entries


def build_file_command(*, path: str, lines: int, search: str) -> str:
    """`tail`, or `grep | tail` when searching — the *last* N matches
    within an allowed file, not the first N, so a search against a huge
    log still returns its most recent hits rather than possibly nothing
    from years ago."""
    quoted_path = shlex.quote(path)
    clamped = _clamp_lines(lines)
    if search.strip():
        quoted_search = shlex.quote(search.strip())
        return f"grep -F -- {quoted_search} {quoted_path} 2>/dev/null | tail -n {clamped}"
    return f"tail -n {clamped} -- {quoted_path} 2>/dev/null"


async def view_journal(
    honeypot: Honeypot,
    secret: str | None,
    timeout_seconds: int,
    *,
    lines: int = DEFAULT_LINE_LIMIT,
    search: str = "",
    since: str = "",
    until: str = "",
    priority: str = "",
    unit: str = "",
    boot: str = "",
) -> tuple[list[JournalEntry], str | None, str | None]:
    """Connect to a honeypot and return the requested slice of its systemd
    journal the way `parse_journal_json` does — entries plus this app's
    own uid/address on the honeypot. Requires a pinned host key."""
    command = build_journal_command(
        lines=lines,
        search=search,
        since=since,
        until=until,
        priority=priority,
        unit=unit,
        boot=boot,
        structured=True,
    )
    async with await open_connection(honeypot, secret, timeout_seconds) as conn:
        result = await conn.run(command, check=False, timeout=timeout_seconds)
    stdout = result.stdout or ""
    return parse_journal_json(stdout if isinstance(stdout, str) else stdout.decode())


async def view_file(
    honeypot: Honeypot,
    secret: str | None,
    timeout_seconds: int,
    *,
    path: str,
    lines: int = DEFAULT_LINE_LIMIT,
    search: str = "",
) -> str:
    """Connect to a honeypot and return the last N (optionally
    search-matching) lines of one allowed file. Requires a pinned host key.
    Raises `LogAccessError` — never reaching the honeypot at all — if `path`
    isn't inside `LOG_FILE_ALLOWED_PATHS` or the honeypot's own log."""
    if not _may_read(path, honeypot.opencanary_log_path):
        raise LogAccessError(f'"{path}" is outside the allowed log paths.')

    command = build_file_command(path=path, lines=lines, search=search)
    async with await open_connection(honeypot, secret, timeout_seconds) as conn:
        result = await conn.run(command, check=False, timeout=timeout_seconds)
    stdout = result.stdout or ""
    return stdout if isinstance(stdout, str) else stdout.decode()


async def list_directory(
    honeypot: Honeypot,
    secret: str | None,
    timeout_seconds: int,
    *,
    path: str,
) -> list[tuple[str, bool]]:
    """Connect to a honeypot and return `(name, is_dir)` for each entry
    directly inside `path` — the Logs tab's "browse" picker, so an operator
    never has to already know a file's exact name/path to view it. Same
    `LOG_FILE_ALLOWED_PATHS` restriction and `LogAccessError` as
    `view_file`."""
    settings = get_settings()
    if not is_path_allowed(path, settings.log_file_allowed_path_list):
        raise LogAccessError(f'"{path}" is outside the allowed log paths.')

    command = build_list_directory_command(path)
    async with await open_connection(honeypot, secret, timeout_seconds) as conn:
        result = await conn.run(command, check=False, timeout=timeout_seconds)
    stdout = result.stdout or ""
    return parse_directory_listing(stdout if isinstance(stdout, str) else stdout.decode())


# How much history a live-follow session starts with before streaming.
FOLLOW_INITIAL_LINES = 50


def build_follow_command(
    *,
    source: str,
    path: str,
    search: str,
    priority: str = "",
    unit: str = "",
    own_log: str = "",
) -> str:
    """The streaming (`-f`) variant of each Logs source, for the live-follow
    WebSocket (`app/web/routes/logs_ws.py`): `journalctl -f`, or `tail -F`
    on an allowed file (follows rotation). A search term filters a file
    with `grep --line-buffered` so matches stream immediately rather than
    waiting for a pipe buffer to fill. Same validation as the one-shot
    commands: the path allowlist, plus `own_log`."""
    term = search.strip()
    grep = f" | grep --line-buffered -F -- {shlex.quote(term)}" if term else ""
    n = FOLLOW_INITIAL_LINES
    if source == "journal":
        options = f" -g {shlex.quote(term)}" if term else ""
        if normalize_priority(priority):
            options += f" -p {normalize_priority(priority)}"
        if normalize_unit(unit):
            options += f" -u {shlex.quote(normalize_unit(unit))}"
        return f"journalctl --no-pager -f -n {n}{options}"
    if source == "file":
        if not _may_read(path, own_log):
            raise LogAccessError(f'"{path}" is outside the allowed log paths.')
        return f"tail -n {n} -F -- {shlex.quote(path)} 2>&1{grep}"
    raise LogAccessError(f'Unknown log source "{source}".')
