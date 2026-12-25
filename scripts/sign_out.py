"""
End a user's access at once, for example when the agent does something strange.

A person runs this: it goes through Docker. It ends the user's sessions first, so
there are no new tokens, and then has the sidecar refuse every token they already
have. That is written to the audit log, so it survives a restart. The user can be
signed in again afterwards.

Run from the repo root while the containers are up:
    python scripts/sign_out.py            the agent's user, support_agent_42
    python scripts/sign_out.py admin_7    somebody else
"""
import sys

from lab_containers import START_HINT, answer_request, end_sessions
from sign_in import AGENT_USER


def main():
    user = sys.argv[1] if len(sys.argv) > 1 else AGENT_USER
    problems = 0
    try:
        print(f"Ended {end_sessions(user)} session(s) of {user}.")
    except RuntimeError as e:
        problems += 1
        print(f"NOT DONE, {user} can still get new tokens: {e}")
    try:
        answer_request("revoke", user)
        print("The sidecar now refuses every token they had.")
    except RuntimeError as e:
        problems += 1
        print(f"NOT DONE, tokens {user} already has work for up to 15 minutes: {e}")
    if problems:
        sys.exit(f"Stopping the containers ends all access:\n  docker compose -f sidecar/docker-compose.yml down\n"
                 f"If they were not running, there was nothing to end. {START_HINT}")


if __name__ == "__main__":
    main()
