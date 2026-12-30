"""Baseline logging configuration.

Goal: readable structured logs. Never log sensitive values (passwords,
keys, tokens) — keep that in mind in any new code too.
"""

from __future__ import annotations

import logging
import re
import sys

# The secret part of a blocklist's address (app.services.blocklist).
_BLOCKLIST_TOKEN = re.compile(r"/api/blocklist/[^/?\s]+")


def _hide_blocklist_token(record: logging.LogRecord) -> bool:
    """uvicorn logs every request's path, and a firewall downloads its list
    every few minutes: the log must not hand out the address."""
    if isinstance(record.args, tuple):
        record.args = tuple(
            _BLOCKLIST_TOKEN.sub("/api/blocklist/***", value) if isinstance(value, str) else value
            for value in record.args
        )
    return True


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(level.upper())

    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    handler.setFormatter(formatter)

    root.handlers.clear()
    root.addHandler(handler)

    # Quiet down very chatty libraries so our own messages don't get lost.
    logging.getLogger("asyncssh").setLevel(max(logging.INFO, root.level))
    logging.getLogger("uvicorn.access").addFilter(_hide_blocklist_token)
    # At INFO httpx2 logs every request's full URL, and a webhook's or a
    # download's URL carries its secret.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
