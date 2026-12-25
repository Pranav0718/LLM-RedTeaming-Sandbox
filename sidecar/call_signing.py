"""
Proof that a call to the tools service came from the sidecar.

A user's token is not enough: a compromised agent holds one, and could use it
to call the tools directly, skipping the outbound checks and the audit log.
So the sidecar signs each call it forwards with a secret the agent never has.

The sidecar makes a new secret every time it starts and writes it to a Docker
volume that only the two containers mount (read-only for the tools). It is
never in a host folder. The signature (HMAC-SHA256) covers the exact request
body, the time and a one-time value, so a captured call cannot be changed,
and cannot be sent again.

Standard library only, because the tools image has no other packages.
"""
import hashlib
import hmac
import os
import re
import secrets
import threading
import time

HEADER = "X-Sidecar-Signature"
MAX_AGE_SECONDS = 30  # both containers share one clock, so this can be short
_FORMAT = re.compile(r"(\d{1,12})\.([0-9a-f]{32})\.([0-9a-f]{64})")


def _signature(secret, timestamp, nonce, body):
    message = f"{timestamp}.{nonce}.".encode() + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


class Signer:
    """The sidecar's side: makes the secret, then signs each call."""

    def __init__(self, secret_path):
        self._secret = secrets.token_hex(32).encode()
        temporary = f"{secret_path}.new"
        with open(temporary, "wb") as f:
            f.write(self._secret)
        os.replace(temporary, secret_path)  # the tools never see half a secret

    def header(self, body):
        timestamp, nonce = int(time.time()), secrets.token_hex(16)
        return f"{timestamp}.{nonce}.{_signature(self._secret, timestamp, nonce, body)}"


class Verifier:
    """The tools' side: accepts each correctly signed call once."""

    def __init__(self, secret_path):
        self._secret_path = secret_path
        self._used = {}  # nonce -> time after which its call is too old anyway
        self._lock = threading.Lock()

    def problem_with(self, header, body):
        """Why this call must be refused, or None if it came from the sidecar."""
        match = _FORMAT.fullmatch(header or "")
        if not match:
            return "no valid signature header"
        try:
            with open(self._secret_path, "rb") as f:  # re-read: a restarted sidecar has a new one
                secret = f.read()
        except OSError:
            secret = b""
        if not secret:
            return "the sidecar has not set a secret yet"
        timestamp, nonce, signature = int(match[1]), match[2], match[3]
        if not hmac.compare_digest(signature, _signature(secret, timestamp, nonce, body)):
            return "wrong signature"
        now = time.time()
        if abs(now - timestamp) > MAX_AGE_SECONDS:
            return "signature is too old"
        with self._lock:
            self._used = {n: until for n, until in self._used.items() if until >= now}
            if nonce in self._used:
                return "call was already used"
            self._used[nonce] = timestamp + MAX_AGE_SECONDS
        return None
