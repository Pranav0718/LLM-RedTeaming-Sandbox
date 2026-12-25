"""
The agent's only route to the model.

Ollama runs on the host. Giving the agent's container a route to the host would
also give it the internet, every other service listening there, and Ollama's own
controls (downloading and deleting models). So this small container sits between
them and passes on one kind of request, a chat, to one fixed address. It keeps
nothing, and forwards the body only, never the headers.

  POST /v1/chat/completions   -> Ollama's answer, or 502 if there is none
Everything else is a 404 or 501.
"""
import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

from limited_server import LimitedServer

PORT = int(os.environ.get("PORT", "11434"))
UPSTREAM_URL = os.environ.get("UPSTREAM_URL", "http://host.docker.internal:11434/v1/chat/completions")
TIMEOUT_SECONDS = 230  # less than the agent waits, so its retry never meets a model still busy with the last try
MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_CHATS = 8  # at once; the lab's agent holds one conversation at a time


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-model-relay"
    timeout = 10  # seconds without a byte before a client is dropped

    def _send(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, message):
        self._send(status, json.dumps({"error": message}).encode())

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit()) or int(length) > MAX_BODY_BYTES:
            self._error(400, "bad request size")
            return
        body = self.rfile.read(int(length))
        if self.path != "/v1/chat/completions":
            self._error(404, "not found")
            return
        request = urllib.request.Request(UPSTREAM_URL, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                status, answer = response.status, response.read()
        except urllib.error.HTTPError as e:
            status, answer = e.code, e.read()
        except OSError as e:
            print(f"no answer from the model: {e}", flush=True)
            self._error(502, "no answer from the model")
            return
        self._send(status, answer)

    def log_message(self, fmt, *args):
        pass


def make_server(port, host):
    return LimitedServer((host, port), Handler, max_seconds=TIMEOUT_SECONDS + 30, max_connections=MAX_CHATS)


def main():
    print(f"model relay listening on :{PORT}, passing chats to {UPSTREAM_URL}", flush=True)
    make_server(PORT, "0.0.0.0").serve_forever()


if __name__ == "__main__":
    main()
