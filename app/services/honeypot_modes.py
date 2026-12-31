"""What differs between the honeypots this app can watch.

OpenCanary is the default and the only one this app also installs and
configures. Cowrie and Dionaea are **read-only**: their log is read and
their events shown, nothing about the honeypot itself is ever written.
Looking after the machine below it (updates, reboot, terminal, logs) works
the same for all three.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.db.models.honeypot import Honeypot, HoneypotMode

# What a refused configuration change answers, in every way in.
READ_ONLY_MESSAGE = "This honeypot is read-only: Honeypot Shelf does not configure it."


@dataclass(frozen=True)
class ModeInfo:
    # A proper name, the same in every language.
    name: str
    # Where its JSON log is unless somebody says otherwise.
    default_log_path: str
    # Its systemd unit.
    unit: str


MODES: dict[str, ModeInfo] = {
    # The log path of an OpenCanary honeypot is then read from its own
    # `opencanary.conf` (`app.ssh.facts`).
    HoneypotMode.OPENCANARY: ModeInfo("OpenCanary", "/mnt/tmpfs/opencanary.log", "opencanary"),
    HoneypotMode.COWRIE: ModeInfo(
        "Cowrie", "/home/cowrie/cowrie/var/log/cowrie/cowrie.json", "cowrie"
    ),
    HoneypotMode.DIONAEA: ModeInfo(
        "Dionaea", "/opt/dionaea/var/lib/dionaea/dionaea.json", "dionaea"
    ),
}


def mode_info(honeypot: Honeypot) -> ModeInfo:
    # `mode` is None only on a row not saved yet.
    return MODES[honeypot.mode or HoneypotMode.OPENCANARY]


def is_configurable(honeypot: Honeypot) -> bool:
    """Whether this app may change the honeypot itself (the Config tab,
    templates), not only look after its machine."""
    return (honeypot.mode or HoneypotMode.OPENCANARY) == HoneypotMode.OPENCANARY


def log_path_for(mode: str, given: str | None) -> str:
    return given or MODES[mode].default_log_path


def move_log(honeypot: Honeypot, path: str | None) -> None:
    """Read the log at `path` from now on, from its beginning. Nothing
    changes for None or the path it already has."""
    if path is None or path == honeypot.opencanary_log_path:
        return
    honeypot.opencanary_log_path = path
    honeypot.opencanary_log_offset = 0
    honeypot.log_inode = None
    honeypot.log_unreadable = False
