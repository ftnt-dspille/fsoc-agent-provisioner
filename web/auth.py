"""Admin login for the web UI: password hashing, login rate limit, sessions.

Single admin password. It is stored only as an scrypt hash. Session tokens are
random, held server-side as SHA-256 digests, and expire after a fixed time.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

log = logging.getLogger("agent-web.auth")

SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
MAX_PASSWORD_CHARS = 1024


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                        dklen=SCRYPT_DKLEN, maxmem=SCRYPT_MAXMEM)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check of ``password`` against an ``hash_password`` string."""
    if not stored or len(password) > MAX_PASSWORD_CHARS:
        return False
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64),
                            n=int(n), r=int(r), p=int(p), dklen=len(expected),
                            maxmem=SCRYPT_MAXMEM)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


def resolve_admin_hash(admin_password: str, admin_password_hash: str,
                       hash_file: Path) -> str:
    """The admin hash to check logins against.

    Order: PROVISIONER_ADMIN_PASSWORD_HASH, then PROVISIONER_ADMIN_PASSWORD,
    then the hash file in the data directory. If none exists, a random
    password is generated, its hash saved (owner-only), and the password is
    printed once to stderr. The plain password is never written to disk."""
    if admin_password_hash:
        return admin_password_hash
    if admin_password:
        return hash_password(admin_password)
    if hash_file.exists():
        return hash_file.read_text().strip()
    password = secrets.token_urlsafe(18)
    hash_file.parent.mkdir(parents=True, exist_ok=True)
    stored = hash_password(password)
    fd = os.open(hash_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(stored + "\n")
    os.chmod(hash_file, 0o600)
    print("=" * 60, file=sys.stderr)
    print("No admin password was configured. A random one was generated.", file=sys.stderr)
    print(f"Admin password (shown once): {password}", file=sys.stderr)
    print(f"Only its hash is stored in {hash_file}.", file=sys.stderr)
    print("Set PROVISIONER_ADMIN_PASSWORD to choose your own.", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
    return stored


class LoginLimiter:
    """Per-client failed-login throttle: ``max_failures`` within ``window_s``
    locks the client out for ``lockout_s``. A success clears its record."""

    def __init__(self, max_failures: int = 5, window_s: float = 300.0,
                 lockout_s: float = 300.0, clock: Callable[[], float] = time.monotonic):
        self.max_failures = max_failures
        self.window_s = window_s
        self.lockout_s = lockout_s
        self._clock = clock
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> float:
        """Seconds until ``key`` may try again (0 when allowed)."""
        with self._lock:
            now = self._clock()
            until = self._locked_until.get(key, 0.0)
            if until > now:
                return until - now
            self._locked_until.pop(key, None)
            return 0.0

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            recent = [t for t in self._failures.get(key, []) if now - t < self.window_s]
            recent.append(now)
            if len(recent) >= self.max_failures:
                self._locked_until[key] = now + self.lockout_s
                recent = []
            self._failures[key] = recent
            if len(self._failures) > 10000:           # bound memory under spray attacks
                self._failures.clear()

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)


class SessionStore:
    """Server-side login sessions. Tokens are random; only their SHA-256 digest
    is kept, so a memory dump does not yield a usable cookie."""

    def __init__(self, ttl_s: float, clock: Callable[[], float] = time.time):
        self.ttl_s = ttl_s
        self._clock = clock
        self._expiry: dict[str, float] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._expiry = {d: e for d, e in self._expiry.items() if e > now}
            self._expiry[self._digest(token)] = now + self.ttl_s
        return token

    def valid(self, token: Optional[str]) -> bool:
        if not token:
            return False
        digest = self._digest(token)
        with self._lock:
            expiry = self._expiry.get(digest)
            if expiry is None:
                return False
            if self._clock() >= expiry:
                self._expiry.pop(digest, None)
                return False
            return True

    def revoke(self, token: Optional[str]) -> None:
        if token:
            with self._lock:
                self._expiry.pop(self._digest(token), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._expiry)


if __name__ == "__main__":  # python3 web/auth.py --hash  (prints a hash for PROVISIONER_ADMIN_PASSWORD_HASH)
    import getpass
    if len(sys.argv) > 1 and sys.argv[1] == "--hash":
        pw = getpass.getpass("New admin password (hidden): ")
        if len(pw) < 12:
            sys.exit("use at least 12 characters")
        if getpass.getpass("Repeat: ") != pw:
            sys.exit("passwords differ")
        print(hash_password(pw))
    else:
        sys.exit("usage: python3 web/auth.py --hash")
