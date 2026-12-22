"""Password hashing for local accounts — Argon2id via `argon2-cffi`, the
current OWASP-recommended default (memory-hard, tunable, better GPU/ASIC
resistance than bcrypt/PBKDF2).

Also used for TOTP recovery codes (`app.db.models.totp_recovery_code`) — a
recovery code is functionally a backup password, so it's hashed the same way.
"""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

_hasher = PasswordHasher()

# Login identifier: lowercase letters/digits plus `.`, `_`, `-`; must start
# with a letter or digit. This is also the LDAP bind username and (compared
# against a claim) the OIDC identity — restricting the character set avoids
# ever needing to worry about it inside an LDAP search filter or a URL, on
# top of `app.auth.ldap` filter-escaping it anyway as defense in depth.
USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,63}$")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """True if `password` matches `password_hash`. Never raises — an
    unrecognized/corrupted hash is treated as a non-match, not an error."""
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


# Argon2 gets threads of its own. The default pool (`asyncio.to_thread`) is
# also where requests wait for a honeypot's answer, minutes at a time: a few
# of those would leave nobody able to sign in. Few threads, because each
# check also takes tens of megabytes of memory.
_hashing_pool = ThreadPoolExecutor(
    max_workers=min(4, os.cpu_count() or 1), thread_name_prefix="argon2"
)


async def _in_hashing_pool[T](work: Callable[[], T]) -> T:
    return await asyncio.get_running_loop().run_in_executor(_hashing_pool, work)


async def verify_password_async(password_hash: str, password: str) -> bool:
    """`verify_password` off the event loop: one Argon2 check takes tens of
    milliseconds of CPU, during which no other request would be served."""
    return await _in_hashing_pool(lambda: verify_password(password_hash, password))


async def hash_password_async(password: str) -> str:
    """`hash_password` off the event loop, same reason."""
    return await _in_hashing_pool(lambda: hash_password(password))


@lru_cache(maxsize=1)
def _decoy_hash() -> str:
    return hash_password("not a real account")


async def spend_password_check(password: str) -> None:
    """Take as long as checking a real password, for a login that has
    nothing to check (no such account, or a disabled one) — answering at
    once would tell a stranger which usernames exist."""
    await _in_hashing_pool(lambda: verify_password(_decoy_hash(), password))


def needs_rehash(password_hash: str) -> bool:
    """True if `password_hash` was made with weaker parameters than the
    hasher's current defaults — call after a successful `verify_password`
    and re-hash with `hash_password` if so, so hashes made under an older
    version of this app opportunistically get stronger over time."""
    return _hasher.check_needs_rehash(password_hash)
