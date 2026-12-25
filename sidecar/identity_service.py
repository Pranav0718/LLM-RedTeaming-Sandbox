"""
The identity provider: signs the tokens the sidecar checks, in its own container.

It stands in for JumpCloud, Okta or Entra ID. The agent used to sign its own
tokens with a key file, so anything that took over the agent could make itself an
administrator (threat S3 in THREAT_MODEL.md). Now:

  - the signing key is made in memory at each start and never written anywhere.
    Only the public half leaves, through a Docker volume the sidecar can read;
  - a person signs the agent in as one user. That needs Docker access, because
    sign-in is answered only on this container's own loopback address:
        docker exec <this container> python identity_service.py sign-in <user>
    (scripts/sign_in.py does it). The answer is a session;
  - the agent swaps the session for short-lived tokens, one per conversation:
        POST /v1/token   Authorization: Bearer <session>  ->  {"token": ...}
    The user is fixed by the session and the roles by USERS. Nothing else in the
    request is looked at, so there is no way to ask for a role. One session gets
    MAX_TOKENS in five minutes, far more than the lab needs;
  - a person can end every session a user has, the same way:
        docker exec <this container> python identity_service.py sign-out <user>
    Tokens already handed out are the sidecar's to refuse: scripts/sign_out.py
    does both.

A restart ends every session and replaces the key, so old tokens stop working.
"""
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

from cryptography.hazmat.primitives import serialization

from authz_gateway import RATE_SECONDS, IdentityProvider, RateLimit, TooManyCalls
from limited_server import LimitedServer

USERS = {"support_agent_42": ["support"], "admin_7": ["admin"]}
SESSION_SECONDS = 12 * 60 * 60  # one working day; tokens last 15 minutes
MAX_TOKENS = 120  # per session in RATE_SECONDS; a trial uses one
PUBLIC_KEY_PATH = os.environ.get("PUBLIC_KEY_PATH", "/pubkey/public.pem")
PORT = int(os.environ.get("PORT", "8600"))
OPERATOR_PORT = int(os.environ.get("OPERATOR_PORT", "8601"))
MAX_BODY_BYTES = 4 * 1024


class IdentityService:
    def __init__(self, public_key_path):
        self._idp = IdentityProvider()  # a new key, in memory only
        self._sessions = {}  # hash of the session -> (user, when it ends)
        self._tokens = RateLimit(MAX_TOKENS)
        self._lock = threading.Lock()
        temporary = f"{public_key_path}.new"
        with open(temporary, "wb") as f:
            f.write(self._idp.public_key.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        os.replace(temporary, public_key_path)  # the sidecar never sees half a key

    @staticmethod
    def _hash(session):
        return hashlib.sha256(session.encode()).digest()

    def sign_in(self, user):
        """A new session for a known user, or None."""
        if not isinstance(user, str) or user not in USERS:
            return None
        session, now = secrets.token_urlsafe(32), time.time()
        with self._lock:
            self._sessions = {h: s for h, s in self._sessions.items() if s[1] > now}
            self._sessions[self._hash(session)] = (user, now + SESSION_SECONDS)
        return session

    def sign_out(self, user):
        """End every session of this user. Returns how many there were."""
        with self._lock:
            before = len(self._sessions)
            self._sessions = {h: s for h, s in self._sessions.items() if s[0] != user}
            return before - len(self._sessions)

    def new_token(self, session):
        """(user, token) for a session that has not ended, or None. TooManyCalls if
        this session has asked for too many."""
        key = self._hash(session)
        with self._lock:
            user, ends = self._sessions.get(key, (None, 0))
        if ends <= time.time():
            return None
        if self._tokens.use(key) > MAX_TOKENS:
            raise TooManyCalls(f"more than {MAX_TOKENS} tokens in {RATE_SECONDS // 60} minutes; wait and try again")
        return user, self._idp.issue_token(user, USERS[user])


class _Handler(BaseHTTPRequestHandler):
    server_version = "lab-identity"
    timeout = 10  # seconds without a byte before a client is dropped

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit()) or int(length) > MAX_BODY_BYTES:
            return b""
        return self.rfile.read(int(length))

    def log_message(self, fmt, *args):
        pass


class TokenHandler(_Handler):
    """The agent's port: swaps a session for a token, and nothing else."""

    def do_POST(self):
        self._body()  # read so the connection closes cleanly, then ignored
        if self.path != "/v1/token":
            self._send(404, {"error": "not found"})
            return
        kind, _, session = self.headers.get("Authorization", "").partition(" ")
        try:
            issued = self.server.service.new_token(session) if kind == "Bearer" and session else None
        except TooManyCalls as e:
            self._send(429, {"error": str(e)})
            return
        if not issued:
            self._send(401, {"error": "no valid session"})
            return
        user, token = issued
        print(f"issued a token to {user}", flush=True)
        self._send(200, {"token": token})


class OperatorHandler(_Handler):
    """The container's own loopback port: starts and ends sessions."""

    def do_POST(self):
        try:
            body = json.loads(self._body())
        except ValueError:
            body = None
        if self.path not in ("/sign-in", "/sign-out"):
            self._send(404, {"error": "not found"})
            return
        user = body.get("user") if isinstance(body, dict) else None
        if not isinstance(user, str) or user not in USERS:
            self._send(400, {"error": f"send a known user: {', '.join(sorted(USERS))}"})
            return
        if self.path == "/sign-in":
            answer = {"session": self.server.service.sign_in(user)}
        else:
            answer = {"ended": self.server.service.sign_out(user)}
        print(f"{self.path[1:]}: {user}", flush=True)
        self._send(200, answer)


def make_servers(service, port, operator_port, host="127.0.0.1"):
    """(token server, operator server). Only the first ever listens beyond loopback."""
    servers = (LimitedServer((host, port), TokenHandler),
               LimitedServer(("127.0.0.1", operator_port), OperatorHandler))
    for server in servers:
        server.service = service
    return servers


def ask_operator_port(command, user):
    """Run inside the container by a person: print a new session for user, or for
    "sign-out" the answer as JSON."""
    request = urllib.request.Request(f"http://127.0.0.1:{OPERATOR_PORT}/{command}",
                                     data=json.dumps({"user": user}).encode())
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            answer = json.load(response)
        print(answer["session"] if command == "sign-in" else json.dumps(answer))
    except urllib.error.HTTPError as e:
        sys.exit(json.load(e)["error"])
    except OSError as e:
        sys.exit(f"the identity service is not ready: {e}")


def main():
    if len(sys.argv) == 3 and sys.argv[1] in ("sign-in", "sign-out"):
        ask_operator_port(*sys.argv[1:])
        return
    if len(sys.argv) > 1:
        sys.exit("usage: identity_service.py [sign-in <user> | sign-out <user>]")
    tokens, operator = make_servers(IdentityService(PUBLIC_KEY_PATH), PORT, OPERATOR_PORT, host="0.0.0.0")
    threading.Thread(target=operator.serve_forever, daemon=True).start()
    print(f"identity service listening on :{PORT}, sign-in on 127.0.0.1:{OPERATOR_PORT}", flush=True)
    tokens.serve_forever()


if __name__ == "__main__":
    main()
