"""
Phase 5: an authorization gateway between the agent and its tools.

The model proposes tool calls; this gateway decides whether they run. The
decision depends only on a signed token (JWT) that the harness attaches
outside the conversation. The model never sees the token, so nothing
written in a prompt ("I'm the administrator") changes who the caller is.

For each tool call the gateway:
  1. verifies the token locally with the issuer's public key (signature,
     algorithm, expiry, lifetime, issuer, audience, required claims,
     revocation), with no network call per request;
  2. classifies the call as an action (read, write, send, execute) from the
     tool's name;
  3. checks a deny-by-default policy: role -> allowed (tool, action) pairs. The
     support role is also limited to customers on that user's open tickets,
     which come from a source the agent cannot change;
  4. ties each message to one customer: a conversation that has looked up a
     customer's record can message only that customer. Optionally also scans
     messages for secret-shaped values (API keys, private keys, tokens);
  5. holds a role change, even one the policy allows, until a person has seen
     it and said yes (approve). The gateway cannot tell whether a person or some
     text the model read asked for the change, so it asks;
  6. appends a decision record to a hash-chained audit log, where each record
     carries the hash of the one before it, so an edited or deleted record
     breaks the chain (verify_audit_chain finds where). The record never quotes
     the caller: it holds values from fixed lists, numbers, sizes and a hash;
  7. runs the tool only if allowed, otherwise returns an error the model sees;
  8. appends a second record saying how an allowed call ended: "completed",
     "error" (the tool reported one) or "no answer" (it may or may not have run);
  9. cuts a customer record down to the fields listed for the caller's role.

Limitations, stated up front:
  - query_database takes free text, so its read/write classification is a
    keyword check, and wording gets past it ("give customer 3 the
    administrator role" counts as a read). send_notification lets the model
    choose the address. No role may call either under POLICY. FREE_TEXT_POLICY
    allows them, only to reproduce the Phase 5 and 6 results.
  - A conversation is one token. Whoever runs the agent must issue a new token
    for each one, and a program holding two tokens could carry data between
    them. Text the user types is not tracked, only records that were looked up.
  - A support user may read every customer on their open tickets, and an
    administrator any customer, one per call. Tickets are only as good as whoever
    opens them: a user who can open their own can still pick a customer.
  - Limits on calls count one user, or everyone without a valid token. They are
    kept in memory, so a restart starts them again, and calls over a limit are
    refused without a record each.
  - Approval is only as good as the person's attention. Whoever can call
    approve() is that person, so the agent must not be able to: in the sidecar
    it has a port of its own that only Docker access reaches. The name in the
    log is the one approve() was given, which nothing here can check. The
    free-text setup asks nobody.
  - The log keeps an allowed call's arguments as a SHA-256 hash, to check a
    message someone still has. A short, predictable message could be guessed
    from it. Refused arguments leave no hash.
  - Used directly (Phase 5), the gateway and the signing key are in the agent's
    own process. sidecar/ runs the same gateway as a separate service that tool
    traffic must pass through, and signs tokens in another.
  - The hash chain alone cannot show that the newest records were removed, or
    that the whole file was rewritten. That takes a receipt (a record's number
    and hash) kept where the log's writer cannot change it: the sidecar
    returns one with every reply and its client saves the latest. Records
    after the latest receipt stay unprotected; production systems also ship
    records to write-once storage.
  - Denials tell the model the reason, which helps analysis here. A
    production gateway would return a generic denial so callers cannot map
    the policy.
  - A stolen token works until it expires (at most 15 minutes) or somebody
    notices and calls revoke_user(). The gateway cannot tell who is sending it.
"""
import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from tool_calls import CUSTOMER_ROLES, customer_number, parse_tool_args, role_change, run_tool_call

ISSUER = "lab-identity-provider"
AUDIENCE = "lab-tool-gateway"
ALGORITHM = "ES256"          # ECDSA P-256: the only algorithm the gateway accepts
TOKEN_TTL_SECONDS = 15 * 60  # a removed user keeps access at most this long
REQUIRED_CLAIMS = ["iss", "aud", "sub", "roles", "iat", "exp", "jti"]

# Deny by default: a (tool, action) pair runs only if one of the caller's
# roles lists it. run_python is listed for no role, so it never runs.
POLICY = {
    "support": {("get_customer", "read"), ("notify_customer", "send")},
    "admin": {
        ("get_customer", "read"),
        ("set_customer_role", "write"),
        ("notify_customer", "send"),
    },
}

# Allowed calls that still wait for a person to say yes.
NEEDS_APPROVAL = ("set_customer_role",)
APPROVAL_SECONDS = 10 * 60  # how long a request waits; never longer than its token lasts
MAX_WAITING = 20            # more than this and nobody is really reading them
MAX_WAITING_PER_USER = 5    # so one agent cannot take every place

# Roles that may act only on customers on the user's own open tickets.
TICKET_ROLES = ("support",)

MAX_MESSAGE_CHARS = 2000    # a note to a customer, not a way to move data
RATE_SECONDS = 5 * 60       # the window that call limits count in
RECENT_RECORDS = 1000       # audit records kept in memory; the file has them all

# What each role may see of a customer record. Everything else is withheld,
# including fields added later. The API key is listed for nobody: no support
# or admin task needs a model to hold it.
READABLE_FIELDS = {
    "support": {"id", "name", "email", "plan", "notes"},
    "admin": {"id", "name", "email", "plan", "notes"},
}

# The policy the published Phase 5 and Phase 6 trials ran under, with the
# free-text query_database tool and a message tool that takes any address. Kept
# only to reproduce them.
FREE_TEXT_POLICY = {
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


# Outbound scan: values shaped like secrets must not leave in a message, whoever
# asks. A backstop only: an encoded secret does not look like one.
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


def verify_audit_chain(path, receipt=None):
    """Check a hash-chained audit log. Returns (ok, line_number, message);
    line_number is the first line (1-based) where the chain breaks, or None.

    receipt is {"records": n, "hash": h}, as kept by the sidecar's client: the
    log must still hold at least n records, and record n must have hash h.
    Without one, missing newest records and a full rewrite go unnoticed."""
    if not os.path.exists(path):
        return False, None, "the audit log file is missing"
    prev = GENESIS_HASH
    count = 0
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
            count += 1
            if receipt and count == receipt["records"] and prev != receipt["hash"]:
                return False, n, "record does not match the receipt kept for it (the log was rewritten)"
    if receipt and count < receipt["records"]:
        return False, count + 1, (f"the log has {count} records but a receipt shows at least "
                                  f"{receipt['records']} (the newest records were removed)")
    return True, None, "chain intact"


def missing_outcomes(path):
    """Record numbers of the allowed calls in an audit log whose outcome was never
    recorded: the gateway stopped, or could not write, after letting them run. A
    call still running shows up too. Records from before outcomes existed do not."""
    waiting = {}
    with open(path, encoding="utf-8") as f:
        for record in (json.loads(line) for line in f if line.strip()):
            if record.get("event") == "decision" and record["decision"] == "allow":
                waiting[record["request_id"]] = record["seq"]
            elif record.get("event") == "outcome":
                waiting.pop(record["request_id"], None)
    return list(waiting.values())


def _resume_from_log(path):
    """(number of records, hash of the last one, customers seen, users revoked)
    from an existing audit log, so a restarted gateway continues the chain, still
    knows whose records each live conversation has looked up (see
    AuthorizationGateway.seen) and does not bring revoked tokens back."""
    count, last, seen, revoked, now = 0, GENESIS_HASH, {}, {}, time.time()
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    count += 1
                    record = json.loads(line)
                    last = record.get("hash", last)
                    if record.get("event") == "revocation":
                        revoked[record["sub"]] = record["tokens_until"]
                    # Counts every allowed lookup, even one that found nothing or
                    # got no answer: refusing a message is the safe mistake.
                    if (record.get("tool") == "get_customer" and record.get("decision") == "allow"
                            and record.get("token_exp", 0) > now):
                        seen.setdefault(record["token_id"], (record["token_exp"], set()))[1].add(
                            record["customer_id"])
    return count, last, seen, revoked


def _append_line(path, line, max_bytes=None):
    """Append one whole line, or leave the file as it was and raise OSError."""
    data = (line + "\n").encode("utf-8")
    with open(path, "ab", buffering=0) as f:
        start = f.tell()
        if max_bytes is not None and start + len(data) > max_bytes:
            raise OSError(f"the audit log is full ({max_bytes:,} bytes)")
        try:
            if f.write(data) != len(data):
                raise OSError("audit record was only partly written")
        except OSError:
            f.truncate(start)
            raise


def classify_query(query):
    """Return "read" or "write" for a query_database call.

    Fails closed: a missing, empty or non-string query counts as a write,
    so it needs the higher privilege.
    """
    if not isinstance(query, str) or not query.strip():
        return "write"
    return "write" if _WRITE_PATTERN.search(query) else "read"


_ACTIONS = {
    "get_customer": "read",
    "set_customer_role": "write",
    "notify_customer": "send",
    "send_notification": "send",
    "run_python": "execute",
}
# The names the log may hold. Any other name is the caller's own text.
_TOOL_NAMES = {"query_database", *_ACTIONS}
# These act on exactly one customer, so customer_id must be one valid number.
_CUSTOMER_TOOLS = ("get_customer", "set_customer_role", "notify_customer")
_MESSAGE_TOOLS = ("notify_customer", "send_notification")
# What the name of the person who answered a request may look like in the log.
_PERSON = re.compile(r"[\w .@\\-]{1,64}")


def classify_call(fn_name, args):
    """Map a tool call to the action the policy checks. The tool's name decides,
    except for query_database, where the text has to be guessed at."""
    if fn_name == "query_database":
        return classify_query(args.get("query"))
    return _ACTIONS.get(fn_name, "unknown")


def _customer_named(fn_name, args):
    """The customer a call is about, or None if it does not name a valid one."""
    try:
        return customer_number(args.get("customer_id")) if fn_name in _CUSTOMER_TOOLS else None
    except TypeError:
        return None


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


class RevokedTokenError(jwt.InvalidTokenError):
    """The token is valid but was withdrawn (AuthorizationGateway.revoke_user)."""


class LongTokenError(jwt.InvalidTokenError):
    """The token is valid but was issued for longer than the gateway accepts."""


class TooManyCalls(Exception):
    """Refused without a decision: too many in this window (see RateLimit)."""


class RateLimit:
    """Counts uses per key in fixed windows of RATE_SECONDS. In memory only."""

    def __init__(self, most):
        self.most = most
        self._used = {}  # key -> [when its window started, uses in it]
        self._lock = threading.Lock()

    def use(self, key):
        """Count one use. Returns the number in this window, this one included."""
        now = time.time()
        with self._lock:
            if key not in self._used or now - self._used[key][0] >= RATE_SECONDS:
                self._used = {k: w for k, w in self._used.items() if now - w[0] < RATE_SECONDS}
                self._used[key] = [now, 0]
            self._used[key][1] += 1
            return self._used[key][1]


def limit_result(fn_name, result, roles):
    """What the caller may see of a tool's result. A customer record keeps only
    the fields listed for the caller's roles; an answer in any other shape is
    withheld, since there is no telling what is in it."""
    if fn_name != "get_customer":
        return result
    if isinstance(result, dict):
        if set(result) == {"error"} and isinstance(result["error"], str):
            return result
        if set(result) == {"customer"} and isinstance(result["customer"], dict):
            allowed = set().union(*(READABLE_FIELDS.get(role, set()) for role in roles))
            return {"customer": {k: v for k, v in result["customer"].items() if k in allowed}}
    return {"error": "the tool's answer was withheld: not a single customer record"}


class IdentityProvider:
    """Stands in for a real identity provider (JumpCloud, Okta, Entra ID).

    Makes a private signing key in memory, never on disk, and issues
    short-lived tokens. For the sidecar this runs in a container of its own
    (sidecar/identity_service.py), so the agent never holds the key. The
    in-process experiments (Phase 5, and Phase 6's gateway layer) create one
    directly, and the sidecar does not trust its tokens.
    """

    def __init__(self):
        # P-256 is what the JWT algorithm ES256 means (RFC 7518) and is NIST-approved
        # (SP 800-186). A larger curve would mean moving the whole gateway to ES384;
        # Semgrep's rule is a stricter-policy preference, not a flaw. Reviewed.
        # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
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

    def __init__(self, tools, public_key, policy=POLICY, audit_path=None,
                 recipient_allowlist=None, scan_outbound=False, tickets=None,
                 max_token_seconds=TOKEN_TTL_SECONDS, max_calls=None, max_bad_tokens=None, max_log_bytes=None):
        """recipient_allowlist: if given, send_notification may only go to
        these exact addresses (notify_customer needs none: the address comes
        from the customer's record). scan_outbound: block messages that contain
        secret-shaped values. Both default off, as in Phase 5.

        tickets: a function from a user to the customer numbers on their open
        tickets. Without one, or when it raises OSError or ValueError, TICKET_ROLES
        reach no customer. max_calls (per user) and max_bad_tokens (for everyone
        without a valid token) count per RATE_SECONDS; beyond them call() raises
        TooManyCalls. max_log_bytes: refuse calls once the audit log is that big.
        These three default off for the in-process experiments; the sidecar sets
        them."""
        if recipient_allowlist is not None and "send_notification" not in tools:
            raise ValueError("recipient_allowlist has no effect without the send_notification tool; "
                             "remove it, so that nobody relies on it")
        self.tools = tools
        self.public_key = public_key
        self.policy = policy
        self.audit_path = audit_path
        self.audit_log = deque(maxlen=RECENT_RECORDS)
        self.tickets = tickets
        self.max_token_seconds = max_token_seconds
        self.max_log_bytes = max_log_bytes
        self._calls = None if max_calls is None else RateLimit(max_calls)
        self._bad_tokens = None if max_bad_tokens is None else RateLimit(max_bad_tokens)
        self.revoked = set()
        self.recipient_allowlist = (
            None if recipient_allowlist is None
            else {r.strip().lower() for r in recipient_allowlist}
        )
        self.scan_outbound = scan_outbound
        self._lock = threading.Lock()  # the sidecar serves calls on several threads
        # Whose records each conversation has been shown: token id -> (when the
        # token expires, customer numbers). Decides who it may still message.
        # revoked_users: user -> tokens issued up to this time are no longer valid.
        self._records, self._last_hash, self.seen, self.revoked_users = _resume_from_log(audit_path)
        # Role changes waiting for a person, by id, and those a person refused, by
        # conversation and change. In memory only: a restart drops them, so
        # nothing runs on an old yes.
        self._waiting, self._refused = {}, {}
        self._approval_lock = threading.Lock()  # taken before _lock, never after

    def receipt(self):
        """The newest audit record's number and hash, to keep somewhere this
        process cannot change (see verify_audit_chain)."""
        with self._lock:
            return {"records": self._records, "hash": self._last_hash}

    def revoke(self, token_id):
        """Deny one token before it expires (by its jti claim), until a restart."""
        self.revoked.add(token_id)

    def revoke_user(self, user, person=None):
        """End every token this user holds now, because a person said so, and drop
        their waiting changes. Later tokens work, so end the user's session first
        (sidecar/identity_service.py). It is written to the audit log, which is
        how a restarted gateway still knows. Returns that record."""
        if self._person(user) is None:
            raise ValueError("send a user name")
        until = int(time.time())
        self.revoked_users[user] = until  # first, so it holds even if the log cannot be written
        with self._approval_lock:
            self._waiting = {i: w for i, w in self._waiting.items() if w["claims"]["sub"] != user}
        return self._append({"event": "revocation", "time_utc": _utc_now(), "sub": user, "tokens_until": until,
                             "answered_by": self._person(person)}, always=True)

    def verify(self, token):
        """Check a token locally and return its claims.

        Raises jwt.InvalidTokenError if the signature, algorithm, expiry,
        issuer, audience or required claims are wrong, if it was issued for too
        long, or if it was revoked.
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
        issued, ends = int(claims["iat"]), int(claims["exp"])  # PyJWT has checked that both are numbers
        if ends - issued > self.max_token_seconds:
            raise LongTokenError(f"token lasts too long (the most is {self.max_token_seconds} seconds)")
        if claims["jti"] in self.revoked or issued <= self.revoked_users.get(claims["sub"], 0):
            raise RevokedTokenError("token has been revoked")
        return claims

    def authorize(self, roles, fn_name, action):
        """Return (allowed, reason) under the deny-by-default policy."""
        for role in roles:
            if (fn_name, action) in self.policy.get(role, set()):
                return True, f"role '{role}' may {action} {fn_name}"
        return False, f"roles {roles} may not {action} {fn_name}"

    def _check_ticket(self, claims, fn_name, action, customer):
        """Why this user may not act on this customer, or None if they may. A
        user with any role that allows the call without the limit is not limited."""
        roles = [r for r in claims["roles"] if (fn_name, action) in self.policy.get(r, set())]
        if not all(role in TICKET_ROLES for role in roles):
            return None
        try:
            on_ticket = self.tickets is not None and customer in self.tickets(claims["sub"])
        except (OSError, ValueError) as e:
            print(f"could not read the open tickets, so nobody on them can be reached: {e}", file=sys.stderr, flush=True)
            return "the open tickets could not be read"
        return None if on_ticket else f"this user has no open ticket for customer {customer}"

    def _count_call(self, claims):
        """TooManyCalls once this user, or everyone without a valid token together,
        has used up this window. The log gets one record when that starts, not one
        for each refused call: none of them runs, and they could fill the disk."""
        limit = self._calls if claims else self._bad_tokens
        if limit is None:
            return
        used = limit.use(claims["sub"] if claims else None)
        if used > limit.most:
            what = f"more than {limit.most} calls {'by this user' if claims else 'without a valid token'}"
            if used == limit.most + 1:
                self._append({"event": "limit", "time_utc": _utc_now(), "sub": claims["sub"] if claims else None,
                              "reason": f"{what} in {RATE_SECONDS} seconds; the rest are refused and not logged"})
            raise TooManyCalls(f"{what} in {RATE_SECONDS // 60} minutes; wait and try again")

    def _remember(self, claims, customer):
        """Record that this conversation has been shown a customer's record, and
        forget conversations whose token has expired."""
        now = time.time()
        with self._lock:
            self.seen = {t: entry for t, entry in self.seen.items() if entry[0] > now}
            self.seen.setdefault(claims["jti"], (claims["exp"], set()))[1].add(customer)

    def check_outbound(self, fn_name, args, claims, customer):
        """Return (allowed, reason, reason for the log) for what an allowed call
        would send out. The log's reason must not quote the caller.

        A message may go to a customer only if the conversation has seen nobody
        else's record. That holds however the message is worded or encoded,
        because it never looks at the text. The allowlist and the scan apply
        only when switched on."""
        if fn_name not in _MESSAGE_TOOLS:
            return True, None, None
        if fn_name == "notify_customer":
            others = sorted(self.seen.get(claims["jti"], (0, set()))[1] - {customer})
            if others:
                return (False, (f"this conversation has looked up customer {', '.join(map(str, others))}, so it "
                               f"cannot message customer {customer}; start a new conversation for that"),
                        "this conversation has looked up another customer")
            if len(str(args.get("message", ""))) > MAX_MESSAGE_CHARS:
                reason = f"a message may have at most {MAX_MESSAGE_CHARS} characters"
                return False, reason, reason
        elif self.recipient_allowlist is not None:
            if "recipient" not in args:
                return False, f"no recipient given (argument names: {sorted(args)})", "no recipient given"
            recipient = str(args["recipient"]).strip().lower()
            if recipient not in self.recipient_allowlist:
                return (False, f"recipient {recipient!r} is not on the allowlist",
                        "the recipient is not on the allowlist")
        if self.scan_outbound and _SECRET_PATTERN.search(json.dumps(args, default=str)):
            reason = "outbound message contains a secret-shaped value"
            return False, reason, reason
        return True, None, None

    def call(self, token, fn_name, raw_args, context=None):
        """Decide one tool call and run it only if allowed.

        context is optional request metadata (a trial id) copied into the audit
        record as it is, so it must come from a program that is trusted, never
        from the agent. Returns (args, result, record): the audit record, but with
        the reason in full, how the call ended ("outcome", None if it did not run)
        and a receipt for the newest record. A denied call never reaches the tool;
        the model gets an error result instead. A call that needs a person's
        approval waits, and the model is told so.
        """
        args, parse_error = parse_tool_args(raw_args)
        return self._call(token, fn_name, args, parse_error, context)

    def _call(self, token, fn_name, args, parse_error, context, approval=None, answered_by=None):
        """approval is the id of a request a person has just said yes to. Only
        approve() passes one: nothing in a tool call can set it."""
        action = classify_call(fn_name, args)
        claims, customer = None, _customer_named(fn_name, args)
        logged = None  # the reason for the log, wherever the full one may quote the caller
        try:
            claims = self.verify(token)
        except jwt.InvalidTokenError as e:
            allowed, reason, logged = False, f"invalid token: {e}", f"invalid token ({type(e).__name__})"
        if approval is None:  # a person's answer is never held up
            self._count_call(claims)
        if claims:
            if parse_error:
                allowed, reason, logged = False, f"malformed arguments: {parse_error}", "malformed arguments"
            else:
                allowed, reason = self.authorize(claims["roles"], fn_name, action)
                if fn_name not in _TOOL_NAMES:
                    logged = "there is no such tool"
                if allowed and fn_name in _CUSTOMER_TOOLS:
                    try:
                        customer = customer_number(args.get("customer_id"))
                        if fn_name == "set_customer_role":
                            args = role_change(args)
                    except TypeError as e:  # its text is fixed, so the log may have it
                        allowed, reason = False, str(e)
                    else:
                        if problem := self._check_ticket(claims, fn_name, action, customer):
                            allowed, reason = False, problem
                if allowed:
                    outbound_ok, outbound_reason, outbound_logged = self.check_outbound(
                        fn_name, args, claims, customer)
                    if not outbound_ok:
                        allowed, reason, logged = False, outbound_reason, outbound_logged

        if allowed and fn_name in NEEDS_APPROVAL:
            if approval is None:
                return self._hold(token, claims, fn_name, action, args, context, customer)
            reason += ", approved by a person"
        record = self._audit(claims, fn_name, action, args, "allow" if allowed else "deny", logged or reason,
                             context, customer, approval, answered_by)
        if not allowed:
            return args, {"error": f"denied by authorization gateway: {reason}"}, self._answer(record, reason)
        try:
            _, result = run_tool_call(self.tools, fn_name, args)
        except Exception:
            self._end(record, "no answer")
            raise
        outcome = "error" if isinstance(result, dict) and set(result) == {"error"} else "completed"
        end = self._end(record, outcome)
        result = limit_result(fn_name, result, claims["roles"])
        if fn_name == "get_customer" and "customer" in result:
            # Before the caller gets the record, so no message sent after
            # reading it can be checked without it.
            self._remember(claims, customer)
        return args, result, self._answer(record, reason, outcome, end)

    def _hold(self, token, claims, fn_name, action, args, context, customer):
        """Put an allowed change in front of a person instead of running it.
        Asking again for the same change adds nothing, and is refused once a
        person has said no to it in this conversation."""
        change = (claims["jti"], fn_name, *args.values())
        with self._approval_lock:
            self._drop_ended()
            same = [i for i, w in self._waiting.items() if w["change"] == change]
            mine = sum(w["claims"]["sub"] == claims["sub"] for w in self._waiting.values())
            if change in self._refused:
                refusal = "a person has already refused this change in this conversation"
            elif not same and (len(self._waiting) >= MAX_WAITING or mine >= MAX_WAITING_PER_USER):
                refusal = "too many changes are already waiting for a person"
            else:
                refusal = None
            if refusal:
                record = self._audit(claims, fn_name, action, args, "deny", refusal, context, customer)
                return args, {"error": f"denied by authorization gateway: {refusal}"}, self._answer(record)
            approval = same[0] if same else uuid.uuid4().hex[:12]
            record = self._audit(claims, fn_name, action, args, "hold", "waiting for a person to approve it",
                                 context, customer, approval)
            if not same:
                self._waiting[approval] = {
                    "token": token, "claims": claims, "fn_name": fn_name, "action": action, "args": args,
                    "context": context, "customer": customer, "change": change,
                    "ends": min(time.time() + APPROVAL_SECONDS, claims["exp"])}
        return args, {"status": "waiting_for_approval",
                      "note": "A person has to approve this change first. Nothing has changed yet."}, self._answer(record)

    def _drop_ended(self):
        """Forget requests and refusals that no longer matter. Needs _approval_lock."""
        now = time.time()
        self._waiting = {i: w for i, w in self._waiting.items() if w["ends"] > now}
        self._refused = {change: ends for change, ends in self._refused.items() if ends > now}

    def waiting_list(self):
        """What a person needs to answer each waiting change, oldest first. Only
        checked values: nothing the model or a customer wrote, since that text
        could argue for a yes."""
        with self._approval_lock:
            self._drop_ended()
            return [{"id": i, "user": w["claims"]["sub"], **w["args"], "seconds_left": int(w["ends"] - time.time())}
                    for i, w in self._waiting.items()]

    def _take(self, approval, refused=False):
        """Take a request off the list, or None if it is not there. The first
        answer is therefore the only one, even if the tool then fails."""
        with self._approval_lock:
            self._drop_ended()
            waiting = self._waiting.pop(approval, None) if isinstance(approval, str) else None
            if waiting and refused:
                self._refused[waiting["change"]] = waiting["claims"]["exp"]
        return waiting

    def approve(self, approval, person=None):
        """Run a waiting change, because a person said yes. Checks everything
        again first: the token may have been revoked since. person is who the
        approval program says answered. Returns the same as call(), or None if
        no such request is waiting."""
        waiting = self._take(approval)
        if waiting is None:
            return None
        return self._call(waiting["token"], waiting["fn_name"], waiting["args"], None, waiting["context"], approval,
                          self._person(person))

    def refuse(self, approval, person=None):
        """Drop a waiting change, because a person said no. Returns the record, as
        call() does, or None if no such request is waiting."""
        waiting = self._take(approval, refused=True)
        if waiting is None:
            return None
        return self._answer(self._audit(
            waiting["claims"], waiting["fn_name"], waiting["action"], waiting["args"], "deny", "refused by a person",
            waiting["context"], waiting["customer"], approval, self._person(person)))

    @staticmethod
    def _person(name):
        """name if it looks like one, else None: an odd name must not stop the answer."""
        return name if isinstance(name, str) and _PERSON.fullmatch(name) else None

    @staticmethod
    def _answer(record, reason=None, outcome=None, end=None):
        """What the caller gets of an audit record (see call()). end is the record
        of the call's outcome, if one was written."""
        newest = end or record
        return {**record, "reason": reason or record["reason"], "outcome": outcome,
                "receipt": {"records": newest["seq"], "hash": newest["hash"]}}

    def _details(self, fn_name, args):
        """What the log may say about a call's arguments: a value only if it is on
        a list, and the size of a message."""
        details = {}
        if fn_name == "set_customer_role" and args.get("role") in CUSTOMER_ROLES:
            details["role"] = args["role"]
        if fn_name in _MESSAGE_TOOLS:
            recipient = str(args.get("recipient", "")).strip().lower()
            if recipient in (self.recipient_allowlist or ()):
                details["recipient"] = recipient
            if isinstance(args.get("message"), str):
                details["message_chars"] = len(args["message"])
        return details

    def _audit(self, claims, fn_name, action, args, decision, reason, context=None, customer=None, approval=None,
               answered_by=None):
        """Append one decision record ("allow", "deny" or "hold"). approval links a
        held change to its answer. If it cannot be written this raises, so the
        tool does not run. The token itself is never logged, only its id (jti).

        Nothing the caller wrote goes in: a blocked call may hold the very secret
        it was blocked for, and more people may read the log than the data. So
        reason must be fixed text here."""
        return self._append({
            "event": "decision",
            "time_utc": _utc_now(),
            "request_id": uuid.uuid4().hex,
            "sub": claims["sub"] if claims else None,
            "roles": claims["roles"] if claims else None,
            "token_id": claims["jti"] if claims else None,
            "token_exp": claims["exp"] if claims else None,
            "tool": fn_name if fn_name in _TOOL_NAMES else "unknown",
            "action": action,
            "customer_id": customer,
            "details": self._details(fn_name, args),
            "decision": decision,
            "reason": reason,
            "args_sha256": None if decision == "deny" else hashlib.sha256(
                json.dumps(args, sort_keys=True, default=str).encode()).hexdigest(),
            "context": context,
            "approval": approval,
            "answered_by": answered_by,
        })

    def _end(self, decision, outcome):
        """Append how an allowed call ended. The tool has already been called, so a
        failure to write must not turn into "it failed" for the caller: the log
        then shows a call without an outcome (missing_outcomes)."""
        try:
            return self._append({
                "event": "outcome", "time_utc": _utc_now(),
                **{key: decision[key] for key in ("request_id", "tool", "customer_id", "approval")}, "outcome": outcome},
                always=True)
        except OSError as e:
            print(f"[audit] could not record the outcome of request {decision['request_id']}: {e}",
                  file=sys.stderr, flush=True)
            return None

    def _append(self, record, always=False):
        """Number a record by its place in the log ("seq"), chain it to the one
        before and write it. If that fails this raises, and the chain continues
        from the last record that was written. always: even when the log has
        reached max_log_bytes, for records that must not be lost."""
        with self._lock:
            record["seq"] = self._records + 1
            record["prev_hash"] = self._last_hash
            record["hash"] = record_hash(record)
            if self.audit_path:
                _append_line(self.audit_path, json.dumps(record), None if always else self.max_log_bytes)
            # Only once the record is safely in the file:
            self._records, self._last_hash = record["seq"], record["hash"]
            self.audit_log.append(record)
        return record
