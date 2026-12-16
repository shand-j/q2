import http.server
import socketserver
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
BODY = (sys.argv[2] if len(sys.argv) > 2 else "mock-ok").encode()


class Handler(http.server.BaseHTTPRequestHandler):
    """Serve a fixed synthetic plaintext body on every GET request."""

    def do_GET(self):
        """Return HTTP 200 with the configured synthetic body."""
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, fmt, *args):
        """Suppress per-request stderr logging to keep proof output deterministic."""


class ReuseServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Threaded HTTP server with immediate address reuse for disposable containers."""

    allow_reuse_address = True
    daemon_threads = True


ReuseServer(("0.0.0.0", PORT), Handler).serve_forever()
