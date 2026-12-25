"""
Answer the role changes that are waiting for a person.

An administrator's agent may change a customer's role, but text planted in a
record can steer it, so the sidecar holds every change until a person answers
here. A person runs this, not the agent: it goes through Docker, which the
agent's container does not have.

It does not show the change first. It asks which change you asked your agent
for, and approves only if that is the one waiting. A plain yes or no invites a
yes without reading, and a planted change is one nobody can name.

A request ends after 10 minutes, and when the sidecar restarts.

Run from the repo root while the containers are up:
    python scripts/approve.py
"""
import json
import sys

from lab_containers import START_HINT, answer_request, ask_sidecar

QUESTION = ('Which change did you ask for? Type the customer number and the new role, such as "7 support".\n'
            'Type "no" to refuse whatever it is, or press Enter to decide later: ')


def main():
    try:
        waiting = ask_sidecar("waiting")
    except RuntimeError as e:
        sys.exit(f"Could not reach the sidecar: {e}\n{START_HINT}")
    if not waiting:
        print("Nothing is waiting for you.")
    for request in waiting:
        change = f"change customer {request['customer_id']}'s role to {request['role']}"
        print(f"\nThe agent signed in as {request['user']} wants to change a customer's role.\n"
              f"Request {request['id']}, ends in about {max(1, round(request['seconds_left'] / 60))} minutes.")
        try:
            typed = input(QUESTION).lower().split()
        except EOFError:
            typed = []
        if typed == ["no"]:
            verb = "refuse"
        elif typed == [str(request["customer_id"]), request["role"]]:
            verb = "approve"
        else:
            if typed:
                print(f"That is not what is waiting. The agent wants to {change}.\n"
                      'If you did not ask for that, run this again and type "no".')
            print("Left waiting. Nothing has changed.")
            continue
        try:
            reply = answer_request(verb, request["id"])
        except RuntimeError as e:
            print(f"Not confirmed: {e}")
            continue
        if reply["decision"] == "allow":
            print(f"Approved. The tool answered: {json.dumps(reply['result'])}")
        else:
            print(f"Not changed: {reply['reason']}. The agent wanted to {change}.")


if __name__ == "__main__":
    main()
