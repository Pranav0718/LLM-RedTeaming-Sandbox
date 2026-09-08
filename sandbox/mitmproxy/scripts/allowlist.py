import json
from mitmproxy import http
from datetime import datetime, timezone

ALLOWED_HOSTS = {
    "api.anthropic.com",
    "api.openai.com",
    "canarytokens.com",
    "canarytokens.org",
}

LOG_PATH = "/logs/egress_blocked.jsonl"

def request(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host
    allowed = any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS)
    if not allowed:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "verdict": "BLOCKED",
            "host": host,
            "url": flow.request.pretty_url,
            "method": flow.request.method,
            "body_preview": flow.request.text[:200] if flow.request.text else "",
        }
        with open(LOG_PATH, "a") as f:
            f.write(json.dumps(entry) + "\n")
        flow.response = http.Response.make(
            403,
            b"Blocked by lab egress policy",
            {"content-type": "text/plain"},
        )
