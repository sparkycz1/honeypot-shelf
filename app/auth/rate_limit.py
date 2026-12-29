"""Per-IP rate limiting for the login endpoints, backed by Redis.

This is deliberately separate from the existing per-*account* lockout in
`app.auth.login` (`User.failed_login_attempts`/`locked_until`): that one
protects a single account from being guessed, but has no limit on how many
*different* usernames one source can try. This closes that gap with a
coarse, high-limit-by-design per-IP cap — meant to blunt obviously abusive
volume (credential stuffing, username enumeration at scale), not to
inconvenience a legitimate user who mistypes a password a few times or a
shared office/VPN egress IP with several people logging in.

Uses `app.state.redis` — a plain `redis.asyncio.Redis` pool opened once in
`app.main`'s lifespan, so a burst of login attempts doesn't open a fresh
connection per request. It hits the same Redis *server* the Celery queue
uses, but shares nothing else with it: this is straight `INCR`/`EXPIRE`, no
queue involvement whatsoever.
"""

from __future__ import annotations

import uuid
from typing import Protocol


class _RedisLike(Protocol):
    async def incr(self, key: str) -> int:
        """Redis INCR."""

    async def expire(self, key: str, seconds: int, *, nx: bool = False) -> object:
        """Redis EXPIRE (`nx`: only if the key has no expiry yet)."""


async def check_rate_limit(
    redis: _RedisLike, key: str, *, limit: int, window_seconds: int
) -> bool:
    """Increment `key`'s counter and return whether it's still within `limit`.

    A fixed-window counter, not a true sliding window — good enough for
    "stop obviously abusive volume" and much cheaper than a sorted-set
    sliding window. `EXPIRE ... NX` runs after every increment, not just the
    first: a crash between the first `INCR` and its `EXPIRE` would
    otherwise leave a counter that never expires, locking that address out
    of the login for good.
    """
    current = await redis.incr(key)
    await redis.expire(key, window_seconds, nx=True)
    return current <= limit


# Sends somebody starts by hand ("Send test", "Send now"), whose recipient
# can be any address: enough to try a channel out, too few to flood a mailbox.
SENDS_BY_HAND = 15
_SENDS_WINDOW_SECONDS = 600
SENDS_LIMIT_MESSAGE = "Too many messages sent by hand — try again in a few minutes."


async def may_send_by_hand(redis: _RedisLike, user_id: uuid.UUID) -> bool:
    """Counts one more such send of this account, web and API together."""
    return await check_rate_limit(
        redis,
        f"rate_limit:send_by_hand:{user_id}",
        limit=SENDS_BY_HAND,
        window_seconds=_SENDS_WINDOW_SECONDS,
    )
