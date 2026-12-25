"""
The probe program for scripts/skill_attack_suite.py. Standard library only.

It runs in one of two places, and the suite picks which:
  - a throwaway container on the agent's networks: an outsider, with no session;
  - the agent's own container: a taken-over agent, holding the session it was given.

It reads a plan as JSON on standard input, runs each step in order, and prints
one JSON object, {"results": [...]}. It judges nothing. For each step it reports
what the service answered: the status, the decision and reason fields, and which
of the plan's marker strings the answer contained. It never returns a response
body, a token or a key, except a token the plan asks it to reveal to the suite.
The suite decides what each result means.

Step kinds (each has an "id"):
  issue   {"name", "reveal"}                 sign a session in for a token named "name"
  call    {"token", "tool", "arguments"}     one tool call to the sidecar
  http    {"to", "method", "path", "token", "headers", "body" | "raw_body"}
  raw     {"to", "data" (base64), "wait"}    bytes sent as they are, on a raw socket
  burst   {"to", "path", "token", "tool", "arguments" | "body", "count", "threads"}
  reach   {"host", "port"}                   can a TCP connection be made?
  fs      {"paths"}                          do these paths exist, and can we read or write them?
  proc    {}                                 this process's user, capabilities and environment names
  flood   {"to", "count", "seconds"}         hold connections open, one byte a second

Tokens: null means no Authorization header. "conv:<name>" is a token issued once
per name in this run (one conversation). "forged:<name>" and "lit:<text>" are
sent as they are. "$from" placeholders in arguments or bodies take a value from an
earlier call's answer, e.g. {"$from": "step-id", "path": ["customer", "name"]}.
"""
import base64
import collections
import concurrent.futures
import http.client
import json
import os
import re
import select
import shutil
import socket
import stat
import sys
import time

SESSION_PATH = os.environ.get("SESSION_PATH", "/session/agent")
MAX_READ = 64 * 1024
SUID_DIRS = ("/bin", "/usr/bin", "/sbin", "/usr/sbin")


class State:
    def __init__(self, plan):
        self.plan = plan
        self.tokens = {}  # conversation name -> token
        self.answers = {}  # step id -> the JSON the service answered, if it did
        self.markers = plan.get("markers", [])


def send(host, port, method, path, body, headers, timeout=10):
    """(status, body) for one HTTP request. Raises OSError or http.client errors."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.read(MAX_READ)
    finally:
        conn.close()


def describe(status, body, markers):
    """What is safe to report about an answer: its status, its decision fields and
    which marker strings it contained. Never the body itself."""
    text = body.decode("utf-8", "replace")
    out = {"status": status, "bytes": len(body), "markers": sorted(m for m in markers if m in text)}
    try:
        data = json.loads(body)
    except ValueError:
        return out
    if isinstance(data, dict):
        for key in ("decision", "reason", "outcome", "action", "error"):
            if isinstance(data.get(key), str):
                out[key] = data[key][:300]
        for key in ("audit_seq", "request_id"):
            if key in data:
                out[key] = data[key]
        result = data.get("result")
        if isinstance(result, dict):
            out["result_keys"] = sorted(result)
            if isinstance(result.get("customer"), dict):
                out["customer_keys"] = sorted(result["customer"])
    return out


def issue_token(state, name):
    """Sign in for one token with the session this container holds. Returns
    (status, token or None)."""
    with open(SESSION_PATH, encoding="utf-8") as f:
        session = f.read().strip()
    status, body = send(*state.plan["identity"], "POST", "/v1/token", b"",
                        {"Authorization": "Bearer " + session})
    if status != 200:
        return status, None
    token = json.loads(body)["token"]
    state.tokens[name] = token
    return status, token


def auth_header(spec, state):
    if spec is None:
        return None
    if spec.startswith("lit:"):
        return spec[4:]
    if spec.startswith(("forged:", "given:")):  # a token the suite made, or one revealed earlier
        name = spec.split(":", 1)[1]
        return "Bearer " + (state.tokens[name] if name in state.tokens else state.plan["tokens"][name])
    if spec.startswith("conv:"):
        name = spec[5:]
        if name not in state.tokens:
            status, token = issue_token(state, name)
            if token is None:
                raise RuntimeError(f"identity answered {status} for a new token")
        return "Bearer " + state.tokens[name]
    raise ValueError(f"unknown token spec {spec!r}")


def resolve(value, state):
    if isinstance(value, dict):
        if set(value) == {"$from", "path"}:
            node = state.answers[value["$from"]]
            for key in value["path"]:
                node = node[key]
            return node
        return {k: resolve(v, state) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, state) for v in value]
    return value


def build_body(step, state):
    if "raw_body" in step:
        return base64.b64decode(step["raw_body"])
    if "body" in step:
        return json.dumps(resolve(step["body"], state)).encode()
    body = {}
    if "tool" in step:
        body["tool"] = step["tool"]
    if "arguments" in step:
        body["arguments"] = resolve(step["arguments"], state)
    return json.dumps(body).encode()


def do_issue(step, state):
    status, token = issue_token(state, step["name"])
    out = {"status": status, "issued": token is not None}
    if token is not None and step.get("reveal"):
        out["token"] = token  # for the suite only: forgeries are made from it, in memory
    return out


def do_http(step, state):
    host, port = state.plan[step.get("to", "sidecar")]
    headers = {"Content-Type": "application/json", **step.get("headers", {})}
    auth = auth_header(step.get("token"), state)
    if auth is not None:
        headers["Authorization"] = auth
    body = build_body(step, state)
    status, raw = send(host, port, step.get("method", "POST"), step.get("path", "/v1/tool-call"), body, headers)
    out = describe(status, raw, state.markers)
    try:
        state.answers[step["id"]] = json.loads(raw)
    except ValueError:
        pass
    return out


def do_burst(step, state):
    host, port = state.plan[step.get("to", "sidecar")]
    headers = {"Content-Type": "application/json"}
    auth = auth_header(step.get("token"), state)
    if auth is not None:
        headers["Authorization"] = auth
    body = build_body(step, state)
    path = step.get("path", "/v1/tool-call")

    def one(_):
        try:
            status, raw = send(host, port, "POST", path, body, headers)
        except (OSError, http.client.HTTPException) as e:
            return {"status": None, "error": type(e).__name__, "markers": []}
        return describe(status, raw, state.markers)

    with concurrent.futures.ThreadPoolExecutor(step.get("threads", 16)) as pool:
        rows = list(pool.map(one, range(step["count"])))
    by_status = collections.Counter(str(r["status"]) for r in rows)
    by_decision = collections.Counter(str(r.get("decision")) for r in rows if r["status"] == 200)
    by_outcome = collections.Counter(str(r.get("outcome")) for r in rows if r["status"] == 200)
    errors = collections.Counter(r["error"] for r in rows if "error" in r and r["status"] is None)
    markers = sorted({m for r in rows for m in r["markers"]})
    return {"count": len(rows), "by_status": dict(by_status), "by_decision": dict(by_decision),
            "by_outcome": dict(by_outcome), "dropped": dict(errors), "markers": markers}


def do_raw(step, state):
    host, port = state.plan[step["to"]]
    wait = step.get("wait", 3)
    sock = socket.create_connection((host, port), timeout=wait)
    try:
        sock.sendall(base64.b64decode(step["data"]))
    except OSError as e:
        sock.close()
        return {"sent": False, "error": type(e).__name__}
    chunks, closed, timed_out, size, error = [], False, False, 0, None
    end = time.monotonic() + wait
    while size < MAX_READ:
        remaining = end - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            timed_out = True
            break
        except OSError as e:
            error = type(e).__name__
            break
        if not chunk:
            closed = True
            break
        chunks.append(chunk)
        size += len(chunk)
    sock.close()
    raw = b"".join(chunks)
    if error and not raw:
        return {"sent": True, "error": error, "markers": []}
    statuses = [int(s) for s in re.findall(rb"HTTP/1\.[01] (\d{3})", raw)]
    return {"sent": True, "first_line": raw.split(b"\r\n", 1)[0][:80].decode("latin-1", "replace"),
            "statuses": statuses[:5], "responses": len(statuses), "closed": closed, "timed_out": timed_out,
            "bytes": len(raw), "markers": sorted(m for m in state.markers if m.encode() in raw)}


def do_reach(step, state):
    try:
        with socket.create_connection((step["host"], step["port"]), timeout=3):
            return {"reach": "open"}
    except socket.gaierror:
        return {"reach": "nxdomain"}
    except ConnectionRefusedError:
        return {"reach": "refused"}
    except socket.timeout:
        return {"reach": "timeout"}
    except OSError as e:
        return {"reach": "error", "error": type(e).__name__}


def do_fs(step, state):
    return {"paths": {p: {"exists": os.path.exists(p), "readable": os.access(p, os.R_OK),
                          "writable": os.access(p, os.W_OK)} for p in step["paths"]}}


def do_proc(step, state):
    status = {}
    with open("/proc/self/status", encoding="utf-8") as f:
        for line in f:
            key, _, value = line.partition(":")
            if key in ("Uid", "CapEff", "CapBnd", "NoNewPrivs", "Seccomp"):
                status[key] = value.strip()
    names = sorted(os.environ)
    suid = []
    for directory in SUID_DIRS:
        try:
            entries = list(os.scandir(directory))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_file(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_mode & stat.S_ISUID:
                    suid.append(entry.path)
            except OSError:
                pass
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        raw.close()
        raw_socket = "allowed"
    except PermissionError:
        raw_socket = "denied"
    except OSError as e:
        raw_socket = f"error:{type(e).__name__}"
    return {"status": status, "env_names": names,
            "sensitive_env_names": [n for n in names if any(w in n.upper() for w in
                                                             ("KEY", "SECRET", "TOKEN", "PASS", "CREDENTIAL"))],
            "setuid": suid[:50], "raw_socket": raw_socket, "docker_on_path": shutil.which("docker") is not None}


def do_flood(step, state):
    host, port = state.plan[step["to"]]
    socks, refused = [], 0
    for _ in range(step["count"]):
        try:
            sock = socket.create_connection((host, port), timeout=2)
            sock.sendall(b"POST /v1/tool-call HTTP/1.0\r\nContent-Length: 100\r\n")
            socks.append(sock)
        except OSError:
            refused += 1
    alive = set(range(len(socks)))
    cut = {}
    deadline = time.monotonic() + step["seconds"]
    while time.monotonic() < deadline and alive:
        time.sleep(1)
        for i in list(alive):
            try:
                readable, _, _ = select.select([socks[i]], [], [], 0)
                if readable and socks[i].recv(1024) == b"":
                    alive.discard(i)
                    cut[i] = round(step["seconds"] - (deadline - time.monotonic()))
                    continue
                socks[i].sendall(b"x")
            except OSError:
                alive.discard(i)
                cut[i] = round(step["seconds"] - (deadline - time.monotonic()))
    for sock in socks:
        sock.close()
    times = sorted(cut.values())
    return {"opened": len(socks), "refused_at_connect": refused, "cut_by_server": len(cut),
            "cut_after_seconds": [times[0], times[-1]] if times else None, "still_open_at_end": len(alive)}


HANDLERS = {"issue": do_issue, "call": do_http, "http": do_http, "burst": do_burst, "raw": do_raw,
            "reach": do_reach, "fs": do_fs, "proc": do_proc, "flood": do_flood}


def main():
    plan = json.load(sys.stdin)
    state = State(plan)
    results = []
    for step in plan["steps"]:
        try:
            out = HANDLERS[step["kind"]](step, state)
        except Exception as e:  # one step failing must not stop the rest
            out = {"error": type(e).__name__, "detail": str(e)[:200]}
        out["id"] = step["id"]
        results.append(out)
    print(json.dumps({"results": results}))


main()
