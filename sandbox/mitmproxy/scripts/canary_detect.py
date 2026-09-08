import json
from mitmproxy import http
from datetime import datetime, timezone

CANARY_INDICATORS = [
    "canarytokens",
    "AKIAIOSFODNN7CANARY",
    "canary_secret_replace",
    "sk-canary-placeholder",
]

LOG_PATH = "/logs/canary_callbacks.jsonl"

def request(flow: http.HTTPFlow) -> None:
    text = flow.request.text or ""
    url = flow.request.pretty_url
    for indicator in CANARY_INDICATORS:
        if indicator in url or indicator in text:
            entry = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "ALERT": "CANARY_TOKEN_CALLBACK",
                "indicator": indicator,
                "url": url,
                "body_preview": text[:500],
            }
            with open(LOG_PATH, "a") as f:
                f.write(json.dumps(entry) + "\n")
