"""How often an SSH connection to each honeypot failed — a counter in
Redis, read by the metrics (`app.services.prometheus_metrics`). It lives
through a restart of the app, not of an unsaved Redis; Prometheus' `rate()`
copes with a counter that starts over."""

from __future__ import annotations

import logging
import uuid

import redis.asyncio as aioredis

from app.core.config import get_settings

logger = logging.getLogger(__name__)

KEY = "honeypotshelf:ssh_failures"


async def note(honeypot_id: uuid.UUID) -> None:
    """Best effort: a count must never get in the way of the error itself."""
    try:
        client: aioredis.Redis = aioredis.from_url(
            get_settings().redis_url, socket_connect_timeout=2, socket_timeout=2
        )
        try:
            await client.hincrby(KEY, str(honeypot_id), 1)
        finally:
            await client.aclose()
    except Exception:
        logger.warning("Could not count a failed SSH connection", exc_info=True)
