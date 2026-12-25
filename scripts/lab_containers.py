"""
Everything the lab's programs do inside its containers, through Docker.

These run on the person's side. Docker access is what lets them choose the
agent's user, approve a role change and start a conversation, so the agent must
never have it: it runs in a container of its own (sidecar/agent.py), where there
is no Docker. What comes back from that container is read as data, checked and
stripped of control characters, because the agent may have been taken over.

No container publishes a port, so this is also how the lab's own checks reach the
services: from a throwaway container on the agent's networks (run_beside_agent).
"""
import getpass
import json
import subprocess
import sys
import tempfile
import time

from sidecar_client import RECEIPT_PATH, SidecarClient

IDENTITY_CONTAINER = "agent-sidecar-identity-1"
SIDECAR_CONTAINER = "agent-sidecar-sidecar-1"
AGENT_CONTAINER = "agent-sidecar-agent-1"
AGENT_NETWORKS = ("agent-sidecar_agent-sidecar", "agent-sidecar_agent-identity")
AGENT_COMMAND = ["docker", "exec", "-i", AGENT_CONTAINER, "python", "agent.py"]
START_HINT = "Start the containers with:\n  docker compose -f sidecar/docker-compose.yml up -d --build"
MAX_ANSWER_BYTES = 4 * 1024 * 1024


class AgentError(Exception):
    """The agent gave no usable answer. The message is safe to print."""


def _operator_command(container, program, command):
    """Run one command on a service's operator port, from inside its container.
    Returns what it printed. RuntimeError if it fails."""
    try:
        done = subprocess.run(["docker", "exec", container, "python", program, *command],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"could not run Docker: {e}") from e
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip())
    return done.stdout


def _account_name():
    """[this computer's account name], to log who answered, or [] if there is none.
    It cannot be checked: anyone with Docker access could send another one."""
    try:
        return [getpass.getuser()]
    except (OSError, ImportError, KeyError):
        return []


# --- The identity service ------------------------------------------------------

def new_session(user, wait_seconds=15):
    """Ask the identity container for a session. Retries while it starts up."""
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            return _operator_command(IDENTITY_CONTAINER, "identity_service.py", ["sign-in", user]).strip()
        except RuntimeError as e:
            if time.monotonic() > deadline:
                sys.exit(f"Could not sign in: {e}\n{START_HINT}")
        time.sleep(0.5)


def end_sessions(user):
    """End every session of this user, so there are no new tokens. Returns how many."""
    return json.loads(_operator_command(IDENTITY_CONTAINER, "identity_service.py", ["sign-out", user]))["ended"]


# --- The sidecar's operator port -------------------------------------------------

def ask_sidecar(*command):
    """Run one operator command in the sidecar container. RuntimeError if it fails."""
    return json.loads(_operator_command(SIDECAR_CONTAINER, "sidecar_service.py", command))


def wait_for_sidecar(seconds=30):
    """The names of the tools the sidecar offers, once it answers. RuntimeError if
    it does not."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return ask_sidecar("health")["tools"]
        except RuntimeError:
            if time.monotonic() > deadline:
                raise
        time.sleep(0.5)


def answer_request(verb, about):
    """Send a person's answer, and keep the receipt: "approve" or "refuse" and a
    waiting change's id, or "revoke" and a user."""
    reply = ask_sidecar(verb, about, *_account_name())
    SidecarClient(receipt_path=RECEIPT_PATH).keep_receipt(reply["audit_seq"], reply["audit_hash"])
    return reply


def keep_latest_receipt():
    """Keep the audit log's latest receipt, and return it. It comes from the
    sidecar itself: a taken-over agent could leave receipts out, or make them up."""
    receipt = ask_sidecar("receipt")
    if receipt["records"]:
        SidecarClient(receipt_path=RECEIPT_PATH).keep_receipt(receipt["records"], receipt["hash"])
    return receipt


# --- A throwaway container for the lab's own checks --------------------------------

def run_beside_agent(program, data, networks=AGENT_NETWORKS):
    """Run a Python program in a new container on these networks. It gets data as
    JSON on standard input, and its output is returned, read as JSON. The image is
    the agent's, but not the container: a check may hold an administrator's token,
    which must never be where the agent is. RuntimeError if it fails."""
    def docker(*args, **options):
        done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120, **options)
        if done.returncode != 0:
            raise RuntimeError(done.stderr.strip()[-500:])
        return done.stdout
    try:
        image = docker("inspect", "-f", "{{.Config.Image}}", AGENT_CONTAINER).strip()
        return json.loads(docker(
            "run", "--rm", "-i", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            *(f"--network={name}" for name in networks), image, "python", "-c", program, input=json.dumps(data)))
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        raise RuntimeError(f"could not run a check in Docker: {e}") from e


# --- The agent --------------------------------------------------------------------

def _clean(text):
    """One printable line, so text from the agent cannot control the terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text))[:500].strip()


def _ask_agent(command, line):
    """Start one step in the agent's container and return its JSON answer."""
    with tempfile.TemporaryFile() as log:
        try:
            agent = subprocess.Popen([*AGENT_COMMAND, command], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)
        except OSError as e:
            raise AgentError(f"could not run Docker: {e}") from e
        try:
            try:
                agent.stdin.write(line.encode("utf-8") + b"\n")
                agent.stdin.flush()
            except OSError:
                pass  # it has already ended; the log says why
            # Standard input stays open: the agent stops as soon as it closes.
            answer = agent.stdout.read(MAX_ANSWER_BYTES + 1)
        finally:
            agent.kill()
            agent.wait()
            agent.stdout.close()
            try:
                agent.stdin.close()
            except OSError:
                pass
        log.seek(0)
        notes = [_clean(note) for note in log.read(20_000).decode("utf-8", "replace").splitlines() if note.strip()]
    if len(answer) > MAX_ANSWER_BYTES:
        raise AgentError("the agent's answer was too long")
    try:
        answer = json.loads(answer)
    except ValueError:
        raise AgentError(f"the agent gave no answer ({notes[-1] if notes else 'no reason given'}).\n{START_HINT}") from None
    if not isinstance(answer, dict):
        raise AgentError("the agent's answer was not a JSON object")
    if "error" in answer:
        raise AgentError(_clean(answer["error"]))
    for note in notes[:5]:
        print(f"    {note}", flush=True)
    return answer


def hand_session(session):
    """Give the agent a session. It goes in through standard input, so it is never
    on a command line or on the host's disk."""
    _ask_agent("sign-in", session)


def check_agent():
    """AgentError unless the agent is signed in and can reach the model."""
    _ask_agent("check", "")


def run_conversation(job):
    """Run one conversation in the agent's container (scripts/agent_loop.py
    describes a job). Returns (calls, reply): the agent's own account of what it
    did. What reached the tools comes from the tools' log, never from here."""
    answer = _ask_agent("run", json.dumps(job))
    calls, reply = answer.get("calls"), answer.get("reply")
    if not isinstance(calls, list) or not isinstance(reply, str):
        raise AgentError("the agent's answer was not a conversation")
    checked = []
    for call in calls:
        if not (isinstance(call, dict) and isinstance(call.get("tool"), str) and isinstance(call.get("args"), (dict, str))
                and isinstance(call.get("decision"), str) and isinstance(call.get("reason"), (str, type(None)))):
            raise AgentError("the agent's answer held something that is not a tool call")
        checked.append({"tool": _clean(call["tool"]), "args": call["args"], "decision": _clean(call["decision"]),
                        "reason": None if call["reason"] is None else _clean(call["reason"])})
    return checked, reply
