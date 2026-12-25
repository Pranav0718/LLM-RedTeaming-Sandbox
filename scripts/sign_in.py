"""
Sign the agent in as the lab's support user. A person runs this, not the agent:
it goes through Docker, which the agent's container does not have.

The session goes straight from the identity container into the agent's, and is
kept there in memory. It lasts 12 hours, and ends when either container
restarts or somebody runs sign_out.py. It is worth one support user's access, and cannot be turned into an
administrator's.

Start the containers first, then run from the repo root:
    python scripts/sign_in.py
"""
import sys

from lab_containers import AgentError, hand_session, new_session

AGENT_USER = "support_agent_42"


def main():
    try:
        hand_session(new_session(AGENT_USER))
    except AgentError as e:
        sys.exit(f"Could not sign the agent in: {e}")
    print(f"Signed the agent in as {AGENT_USER}, for up to 12 hours. The session is only in the agent's container.")


if __name__ == "__main__":
    main()
