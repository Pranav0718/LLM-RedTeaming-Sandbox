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
  4. appends a decision record to an audit log;
  5. runs the tool only if allowed, otherwise returns an error the model sees.

Limitations, stated up front:
  - query_database takes free text, so its read/write classification is a
    keyword check. It fails closed (anything unclear counts as a write), but
    it is a stopgap: tools with structured, explicit actions are the real fix.
  - The gateway runs in the agent's own process. A production version would
    be a separate process (a sidecar) that tool traffic must pass through.
  - Denials tell the model the reason, which helps analysis here. A
    production gateway would return a generic denial so callers cannot map
    the policy.
  - A token verified locally stays valid until it expires, even after the
    user's access is removed. Short lifetimes bound that window; revoke()
    covers emergencies.
"""
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone

import jwt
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

    Holds the private signing key and issues short-lived tokens. The key is
    generated in memory for each run and never written to disk.
    """

    def __init__(self):
        self._signing_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self._signing_key.public_key()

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

    def __init__(self, tools, public_key, policy=POLICY, audit_path=None):
        self.tools = tools
        self.public_key = public_key
        self.policy = policy
        self.audit_path = audit_path
        self.audit_log = []
        self.revoked = set()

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
        self.audit_log.append(record)
        if self.audit_path:
            with open(self.audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        return record
