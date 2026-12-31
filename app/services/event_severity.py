"""How serious an event is, in three steps — what colours the event types
on the Events, Attackers and address pages:

- `internal`: it came from inside the network. Nobody there has a reason
  to touch a honeypot, so this is the one to look at first.
- `login`: somebody tried to get in or used a service (a password, a
  command, a file).
- `scan`: a port scan or a bare connection, the everyday noise of the
  internet.
"""

from __future__ import annotations

from collections.abc import Iterable

from app.services import foreign_events
from app.services.geoip_display import is_internal_address

INTERNAL = "internal"
LOGIN = "login"
SCAN = "scan"
SEVERITIES = (INTERNAL, LOGIN, SCAN)

# OpenCanary ids where the visitor did something with the service, beyond
# connecting to it (`app.services.opencanary_logtypes`).
LOGIN_TYPES = foreign_events.LOGIN_TYPES | frozenset(
    {
        "2000",  # FTP login
        "3001",  # HTTP login form
        "4002",  # SSH login
        "5000",  # SMB file opened
        "6001",  # Telnet login
        "7001",  # HTTP proxy login
        "8001",  # MySQL login
        "9001",  # MSSQL login
        "9002",
        "12001",  # VNC (reported with the password response)
        "14001",  # RDP
        "16001",  # Git clone
        "17001",  # Redis command
        "18005",  # data sent to a TCP banner
        "20001",  # MongoDB login
    }
)

# Reported from a single packet, with no connection behind it: the sender
# address can be forged (`app.services.blocklist` leaves these out).
SPOOFABLE_TYPES = foreign_events.SPOOFABLE_TYPES | frozenset(
    {
        "5001",  # port scans
        "5002",
        "5003",
        "5004",
        "5005",
        "10001",  # TFTP
        "11001",  # NTP
        "13001",  # SNMP
        "15001",  # SIP
        "19001",  # LLMNR
    }
)


def severity_of(event_type: object, src_ip: str | None) -> str:
    if is_internal_address(src_ip):
        return INTERNAL
    return LOGIN if str(event_type) in LOGIN_TYPES else SCAN


def worst(event_types: Iterable[object], src_ip: str | None) -> str:
    """The most serious of one address's event types."""
    return min((severity_of(t, src_ip) for t in event_types), key=SEVERITIES.index, default=SCAN)
