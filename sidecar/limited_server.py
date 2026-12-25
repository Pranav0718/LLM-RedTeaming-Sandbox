"""
An HTTP server that nobody can tie up by holding connections open.

Python's own ThreadingHTTPServer starts a thread for every connection and waits
as long as the other side likes, so a client that connects and says nothing, or
sends one byte at a time, holds a thread forever. Here a connection is closed
once it has been open too long, however busy it looks, and connections beyond
the limit are closed at once. Every service in the lab uses this.

Standard library only, because the tools and relay images have no other packages.
"""
import socket
import sys
import threading
import time
from http.server import ThreadingHTTPServer

MAX_CONNECTIONS = 32
MAX_SECONDS = 30  # longer than any call takes: the sidecar gives the tools 10 seconds


class LimitedServer(ThreadingHTTPServer):
    def __init__(self, address, handler, max_seconds=MAX_SECONDS, max_connections=MAX_CONNECTIONS):
        self.max_seconds, self.max_connections = max_seconds, max_connections
        self._open = {}  # connection -> when it has to be finished
        self._open_lock = threading.Lock()
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        with self._open_lock:
            full = len(self._open) >= self.max_connections
            if not full:
                self._open[request] = time.monotonic() + self.max_seconds
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:  # no thread to be had: give the place back
            self._forget(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._forget(request)

    def _forget(self, request):
        with self._open_lock:
            self._open.pop(request, None)

    def service_actions(self):
        """Called by serve_forever at least twice a second. Cutting the connection
        makes the thread that was waiting on it stop."""
        super().service_actions()
        now = time.monotonic()
        with self._open_lock:
            late = [request for request, ends in self._open.items() if ends < now]
        for request in late:
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # it finished in the meantime

    def handle_error(self, request, client_address):
        """One line instead of a traceback, so clients cannot fill the output. In one
        write, or lines from several threads would run together."""
        sys.stderr.write(f"dropped a connection from {client_address[0]}: {type(sys.exc_info()[1]).__name__}\n")
        sys.stderr.flush()
