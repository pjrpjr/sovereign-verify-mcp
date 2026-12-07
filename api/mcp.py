"""Vercel pure-Python Streamable HTTP MCP Serverless Function for sovereign-verify-mcp."""

from http.server import BaseHTTPRequestHandler
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sovereign_verify_mcp import handle_http_mcp_request  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def _handle(self) -> None:
        raw_len = self.headers.get("Content-Length") or "0"
        try:
            length = max(0, min(int(raw_len), 2 * 1024 * 1024))
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length > 0 else b""
        status, headers, payload = handle_http_mcp_request(
            self.command,
            self.path,
            body,
            request_headers=dict(self.headers.items()),
        )
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_OPTIONS = _handle

    def log_message(self, format: str, *args: object) -> None:
        return
