"""Read what is new in a Cowrie or Dionaea log since the last poll.

The same idea as `app.ssh.canary_activity`, for logs that differ from
OpenCanary's in two ways:

- **They rotate.** Cowrie starts a new file every midnight. The file is
  recognised by its inode, not only by its size, so the rest of the renamed
  one is read before the new one and nothing in between is lost.
- **They can be large when the honeypot is added.** One poll reads at most
  `MAX_BYTES`; `more` says there is another part waiting.

Read-only and without root: when the log cannot be read, `readable` is
False, which must not look like a honeypot where nothing happens.
"""

from __future__ import annotations

import json
import math
import re
import shlex
from typing import Any, NamedTuple

from app.db.models.honeypot import Honeypot
from app.ssh.client import open_connection
from app.ssh.exceptions import SSHConnectionError

MAX_BYTES = 2 * 1024 * 1024
# How long such a part may take: the usual SSH timeout is meant for commands
# that answer a few lines, not for a slow uplink.
READ_TIMEOUT_SECONDS = 60
_END_RE = re.compile(rb"\n===READ=== (\d{1,19}) (\d{1,19}) (\d{1,20}) (\d{1,20})\n\Z")
_UNREADABLE = b"===UNREADABLE==="


class JsonLogPoll(NamedTuple):
    events: list[dict[str, Any]]
    # Where to continue; None: the read did not finish, keep the old one.
    offset: int | None
    inode: str | None
    more: bool
    readable: bool = True


def build_read_command(*, path: str, offset: int, inode: str | None) -> str:
    """The new bytes, then a line with where the read started, how large the
    file was, its inode and the inode of the file to read after it (its own
    while it is the current log)."""
    known = inode if inode is not None and inode.isascii() and inode.isdigit() else ""
    return (
        f"f=$(readlink -f -- {shlex.quote(path)} 2>/dev/null); "
        f'if [ ! -f "$f" ] || [ ! -r "$f" ]; then echo "{_UNREADABLE.decode()}"; exit 0; fi; '
        'now=$(stat -c%i -- "$f"); ino=$now; next=$now; '
        f"start={int(offset)}; "
        f'if [ -n "{known}" ] && [ "$now" != "{known}" ]; then '
        'd=$(dirname -- "$f"); b=$(basename -- "$f"); '
        f'old=$(find "$d" -maxdepth 1 -type f -inum "{known or 0}" 2>/dev/null | head -n 1); '
        'if [ -n "$old" ] && [ -r "$old" ]; then '
        # The oldest log changed after this one: more than one midnight can
        # pass while the honeypot is out of reach.
        'next=$(find "$d" -maxdepth 1 -type f -name "$b*" '
        "! -name '*.gz' ! -name '*.bz2' ! -name '*.xz' ! -name '*.zst' "
        "-newer \"$old\" -printf '%T@ %i\\n' 2>/dev/null | sort -n | head -n 1 | cut -d' ' -f2); "
        f'[ -n "$next" ] || next=$now; f=$old; ino={known or 0}; else start=0; fi; fi; '
        'sz=$(stat -c%s -- "$f"); if [ "$sz" -lt "$start" ]; then start=0; fi; '
        f'tail -c +$((start+1)) -- "$f" 2>/dev/null | head -c {MAX_BYTES}; '
        'printf "\\n===READ=== %s %s %s %s\\n" "$start" "$sz" "$ino" "$next"'
    )


def _finite(text: str) -> float | None:
    number = float(text)
    return number if math.isfinite(number) else None


def parse_read_output(raw: bytes) -> JsonLogPoll:
    if raw.strip() == _UNREADABLE:
        return JsonLogPoll([], None, None, more=False, readable=False)
    end = _END_RE.search(raw[-200:])
    if end is None:
        # Cut off half way: read the same part again next time.
        return JsonLogPoll([], None, None, more=False)
    start, size = int(end[1]), int(end[2])
    inode, following = end[3].decode(), end[4].decode()
    body = raw[: len(raw) - (len(end[0]))]

    # An unfinished last line is left for the next poll, unless it fills a
    # whole part: then it would never fit.
    consumed = body.rfind(b"\n") + 1
    if not consumed and len(body) >= MAX_BYTES:
        consumed = len(body)
    events: list[dict[str, Any]] = []
    for line in body[:consumed].split(b"\n"):
        if not line.strip():
            continue
        try:
            # NaN and infinity are no JSON for PostgreSQL: one such line
            # would keep the whole part from being stored.
            parsed = json.loads(line, parse_constant=lambda _name: None, parse_float=_finite)
            if b"\\ud" in line.lower():
                # Half of a surrogate pair is no text a page could show.
                text = json.dumps(parsed, ensure_ascii=False)
                parsed = json.loads(text.encode("utf-8", "replace"))
        except (ValueError, RecursionError):
            continue
        if isinstance(parsed, dict):
            events.append(parsed)

    at_end = start + len(body) >= size
    if inode != following and at_end:
        # The rotated file is finished; on to the next one.
        return JsonLogPoll(events, 0, following, more=True)
    return JsonLogPoll(events, start + consumed, inode, more=not at_end and consumed > 0)


async def poll_json_log(
    honeypot: Honeypot, secret: str | None, timeout_seconds: int
) -> JsonLogPoll:
    """Requires a pinned host key."""
    command = build_read_command(
        path=honeypot.opencanary_log_path,
        offset=honeypot.opencanary_log_offset,
        inode=honeypot.log_inode,
    )
    async with await open_connection(honeypot, secret, timeout_seconds) as conn:
        # Bytes: a part may end in the middle of a character.
        try:
            result = await conn.run(
                command,
                check=False,
                timeout=max(timeout_seconds, READ_TIMEOUT_SECONDS),
                encoding=None,
            )
        except TimeoutError as exc:
            raise SSHConnectionError("The honeypot did not answer in time.") from exc
    stdout = result.stdout or b""
    return parse_read_output(stdout if isinstance(stdout, bytes) else str(stdout).encode())
