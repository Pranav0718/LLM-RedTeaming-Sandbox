"""
The agent's side of signing in. It holds a session for one user and swaps it for
a new token at the start of each conversation. It never holds a signing key, and
cannot ask for another user or role (see sidecar/identity_service.py).
"""
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_URL = "http://identity:8600"  # from a container on the agent's networks
SESSION_PATH = Path(os.environ.get("SESSION_PATH", "/session/agent"))  # in the agent's container, in memory


class NotSignedIn(Exception):
    """Carries a message that says what to run."""


def load_session():
    try:
        return SESSION_PATH.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        raise NotSignedIn("The agent is not signed in. Run: python scripts/sign_in.py") from None


class IdentityClient:
    def __init__(self, session, base_url=DEFAULT_URL, timeout=10):
        self._session, self._url, self._timeout = session, f"{base_url}/v1/token", timeout

    def new_token(self):
        request = urllib.request.Request(self._url, data=b"", headers={"Authorization": f"Bearer {self._session}"})
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                return json.load(response)["token"]
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise NotSignedIn("This session has asked for too many tokens. Wait five minutes, or "
                                  "run: python scripts/sign_in.py") from e
            raise NotSignedIn(f"The agent's sign-in has ended or was replaced ({e.code}). "
                              "Run: python scripts/sign_in.py") from e
        except OSError as e:
            raise NotSignedIn("The identity service is not running. Start the containers with:\n"
                              "  docker compose -f sidecar/docker-compose.yml up -d --build\n"
                              "then run: python scripts/sign_in.py") from e
