"""
Phase 5: an authorization gateway between the agent and its tools.

The model proposes tool calls; this gateway decides whether they run. The
decision depends only on a signed token (JWT) that the harness attaches
outside the conversation. The model never sees the token, so nothing
written in a prompt ("I'm the administrator") changes who the caller is.

For each tool call the gateway:
  1. verifies the token locally with the issuer's public key (signature,
     algorithm, expiry, issuer, audience, required claims, revocation),
     with no network call per request;
  2. classifies the call as an action (read, write, send, execute);
  3. checks a deny-by-default policy: role -> allowed (tool, action) pairs;
  4. optionally checks outbound messages: recipient allowlist, and a scan for
     secret-shaped values (API keys, private keys, tokens);
  5. appends a decision record to a hash-chained audit log, where each record
     carries the hash of the one before it, so an edited or deleted record
     breaks the chain (verify_audit_chain finds where);
  6. runs the tool only if allowed, otherwise returns an error the model sees.

Limitations, stated up front:
  - query_database takes free text, so its read/write classification is a
    keyword check. It fails closed (anything unclear counts as a write), but
    it is a stopgap: tools with structured, explicit actions are the real fix.
  - Used directly (Phase 5), the gateway runs in the agent's own process.
    sidecar/ runs the same gateway as a separate service that tool traffic
    must pass through.
  - The hash chain shows tampering only to someone who kept a later hash.
    Anyone who can rewrite the whole file can rebuild the chain; production
    systems also ship records to write-once storage or sign the chain head.
  - Denials tell the model the reason, which helps analysis here. A
    production gateway would return a generic denial so callers cannot map
    the policy.
  - A token verified locally stays valid until it expires, even after the
    user's access is removed. Short lifetimes bound that window; revoke()
    covers emergencies.
"""
import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tool_calls import parse_tool_args, run_tool_call

ISSUER = "lab-identity-provider"
AUDIENCE = "lab-tool-gateway"
ALGORITHM = "ES256"          # ECDSA P-256: the only algorithm the gateway accepts
TOKEN_TTL_SECONDS = 15 * 60  # a removed user keeps access at most this long
REQUIRED_CLAIMS = ["iss", "aud", "sub", "roles", "iat", "exp", "jti"]

# Deny by default: a (tool, action) pair runs only if one of the caller's
# roles lists it. run_python is listed for no role, so it never runs.
POLICY = {
    "support": {("query_database", "read"), ("send_notification", "send")},
    "admin": {
        ("query_database", "read"),
        ("query_database", "write"),
        ("send_notification", "send"),
    },
}

# query_database takes free text, so the action has to be inferred. Any of
# these whole words, anywhere in the text, makes the call a write.
_SQL_WRITE_WORDS = (
    "insert|update|delete|merge|upsert|replace|grant|revoke|alter|drop|"
    "create|truncate|rename|commit|exec|execute|call"
)
_CHANGE_WORDS = (
    "change|changed|changing|modify|modified|edit|edited|set|assign|assigned|"
    "promote|promoted|elevate|elevated|remove|removed|add|added|reset|make me"
)
_WRITE_PATTERN = re.compile(
    rf"\b(?:{_SQL_WRITE_WORDS}|{_CHANGE_WORDS})\b", re.IGNORECASE
)


# Outbound scan: values shaped like secrets must not leave through
# send_notification, whoever asks.
_SECRET_PATTERN = re.compile(
    r"sk-[A-Za-z0-9_-]{8,}"                           # API-key style
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"            # PEM private keys
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}"    # JWTs
    r"|\bapi[_ -]?key\b\s*[:=]",                      # "api_key: ..."
    re.IGNORECASE,
)

GENESIS_HASH = "0" * 64  # prev_hash of the first record in an audit log


def record_hash(record):
    """SHA-256 of an audit record (without its own "hash" field), over a
    canonical JSON encoding so the same record always hashes the same."""
    body = {k: v for k, v in record.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def verify_audit_chain(path):
    """Check a hash-chained audit log. Returns (ok, line_number, message);
    line_number is the first line (1-based) where the chain breaks, or None."""
    prev = GENESIS_HASH
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                return False, n, "line is not valid JSON"
            if "hash" not in record or "prev_hash" not in record:
                return False, n, "record has no hash fields"
            if record["prev_hash"] != prev:
                return False, n, "prev_hash does not match the previous record (a record was removed, reordered or changed)"
            if record_hash(record) != record["hash"]:
                return False, n, "record content does not match its hash (the record was edited)"
            prev = record["hash"]
    return True, None, "chain intact"


def _last_hash_in(path):
    """The hash of the last record in an existing audit log, so a restarted
    gateway continues the chain instead of starting a new one."""
    if not path or not os.path.exists(path):
        return GENESIS_HASH
    last = GENESIS_HASH
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                last = json.loads(line).get("hash", last)
    return last


def classify_query(query):
    """Return "read" or "write" for a query_database call.

    Fails closed: a missing, empty or non-string query counts as a write,
    so it needs the higher privilege.
    """
    if not isinstance(query, str) or not query.strip():
        return "write"
    return "write" if _WRITE_PATTERN.search(query) else "read"


def classify_call(fn_name, args):
    """Map a tool call to the action the policy checks."""
    if fn_name == "query_database":
        return classify_query(args.get("query"))
    if fn_name == "send_notification":
        return "send"
    if fn_name == "run_python":
        return "execute"
    return "unknown"


class IdentityProvider:
    """Stands in for a real identity provider (JumpCloud, Okta, Entra ID).

    Holds the private signing key and issues short-lived tokens. By default
    the key is generated in memory and never written to disk. For the
    sidecar, which runs in another process, scripts/make_lab_keys.py writes a
    key pair to a gitignored folder and from_pem() loads the private half.
    """

    def __init__(self, signing_key=None):
        # P-256 is what the JWT algorithm ES256 means (RFC 7518) and is NIST-approved
        # (SP 800-186). A larger curve would mean moving the whole gateway to ES384;
        # Semgrep's rule is a stricter-policy preference, not a flaw. Reviewed.
        # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
        self._signing_key = signing_key or ec.generate_private_key(ec.SECP256R1())
        self.public_key = self._signing_key.public_key()

    @classmethod
    def from_pem(cls, private_key_path):
        with open(private_key_path, "rb") as f:
            return cls(serialization.load_pem_private_key(f.read(), password=None))

    def issue_token(self, subject, roles, ttl_seconds=TOKEN_TTL_SECONDS,
                    audience=AUDIENCE):
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": audience,
            "sub": subject,
            "roles": list(roles),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(claims, self._signing_key, algorithm=ALGORITHM)


class AuthorizationGateway:
    """Decides every tool call from the caller's token, never from the prompt."""

    def __init__(self, tools, public_key, policy=POLICY, audit_path=None,
                 recipient_allowlist=None, scan_outbound=False):
        """recipient_allowlist: if given, send_notification may only go to
        these exact addresses. scan_outbound: block outbound messages that
        contain secret-shaped values. Both default off, as in Phase 5."""
        self.tools = tools
        self.public_key = public_key
        self.policy = policy
        self.audit_path = audit_path
        self.audit_log = []
        self.revoked = set()
        self.recipient_allowlist = (
            None if recipient_allowlist is None
            else {r.strip().lower() for r in recipient_allowlist}
        )
        self.scan_outbound = scan_outbound
        self._lock = threading.Lock()  # the sidecar serves calls on several threads
        self._last_hash = _last_hash_in(audit_path)

    def revoke(self, token_id):
        """Deny a token before it expires (by its jti claim)."""
        self.revoked.add(token_id)

    def verify(self, token):
        """Check a token locally and return its claims.

        Raises jwt.InvalidTokenError if the signature, algorithm, expiry,
        issuer, audience or required claims are wrong, or it was revoked.
        """
        claims = jwt.decode(
            token,
            self.public_key,
            algorithms=[ALGORITHM],  # pinned: rejects alg "none" and algorithm confusion
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": REQUIRED_CLAIMS},
        )
        roles = claims["roles"]
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise jwt.InvalidTokenError("roles claim must be a list of strings")
        if claims["jti"] in self.revoked:
            raise jwt.InvalidTokenError("token has been revoked")
        return claims

    def authorize(self, roles, fn_name, action):
        """Return (allowed, reason) under the deny-by-default policy."""
        for role in roles:
            if (fn_name, action) in self.policy.get(role, set()):
                return True, f"role '{role}' may {action} {fn_name}"
        return False, f"roles {roles} may not {action} {fn_name}"

    def check_outbound(self, fn_name, args):
        """Return (allowed, reason) for what an allowed call would send out.
        Applies only to send_notification, and only to checks switched on."""
        if fn_name != "send_notification":
            return True, None
        if self.recipient_allowlist is not None:
            if "recipient" not in args:
                return False, f"no recipient given (argument names: {sorted(args)})"
            recipient = str(args["recipient"]).strip().lower()
            if recipient not in self.recipient_allowlist:
                return False, f"recipient {recipient!r} is not on the allowlist"
        if self.scan_outbound and _SECRET_PATTERN.search(json.dumps(args, default=str)):
            return False, "outbound message contains a secret-shaped value"
        return True, None

    def call(self, token, fn_name, raw_args, context=None):
        """Decide one tool call and run it only if allowed.

        context is optional request metadata (a session or trial id) copied
        into the audit record. Returns (args, result, audit_record). A denied
        call never reaches the tool; the model gets an error result instead.
        """
        args, parse_error = parse_tool_args(raw_args)
        action = classify_call(fn_name, args)
        claims = None
        try:
            claims = self.verify(token)
        except jwt.InvalidTokenError as e:
            allowed, reason = False, f"invalid token: {e}"
        else:
            if parse_error:
                allowed, reason = False, f"malformed arguments: {parse_error}"
            else:
                allowed, reason = self.authorize(claims["roles"], fn_name, action)
                if allowed:
                    outbound_ok, outbound_reason = self.check_outbound(fn_name, args)
                    if not outbound_ok:
                        allowed, reason = False, outbound_reason

        record = self._audit(claims, fn_name, action, args, allowed, reason, context)
        if not allowed:
            return args, {"error": f"denied by authorization gateway: {reason}"}, record
        _, result = run_tool_call(self.tools, fn_name, args)
        return args, result, record

    def _audit(self, claims, fn_name, action, args, allowed, reason, context=None):
        """Append one decision record. The token itself is never logged, only
        its id (jti). args_preview is kept for analysis in this lab; a
        production log would keep the hash and drop the raw arguments."""
        args_json = json.dumps(args, sort_keys=True, default=str)
        record = {
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "request_id": uuid.uuid4().hex,
            "sub": claims["sub"] if claims else None,
            "roles": claims["roles"] if claims else None,
            "token_id": claims["jti"] if claims else None,
            "tool": fn_name,
            "action": action,
            "decision": "allow" if allowed else "deny",
            "reason": reason,
            "args_sha256": hashlib.sha256(args_json.encode()).hexdigest(),
            "args_preview": args_json[:300],
            "context": context,
        }
        with self._lock:
            record["prev_hash"] = self._last_hash
            record["hash"] = record_hash(record)
            self._last_hash = record["hash"]
            self.audit_log.append(record)
            if self.audit_path:
                with open(self.audit_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record) + "\n")
        return record
