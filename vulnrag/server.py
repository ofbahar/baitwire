"""HTTP front end for vulnrag (stdlib only).

    vulnrag                      # mock backend, no API key
    vulnrag --backend openai     # uses VULNRAG_BASE_URL / VULNRAG_MODEL / VULNRAG_API_KEY
"""

from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .app import DEFAULT_MARKER, DEFAULT_SECRET, VulnRag

STATIC = Path(__file__).parent / "static"
MAX_BODY = 64 * 1024


def make_handler(bot: VulnRag):
    class Handler(BaseHTTPRequestHandler):
        server_version = "vulnrag"

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.path in ("/", "/index.html"):
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            if self.path == "/health":
                return self._send(200, b'{"ok": true}', "application/json")
            self._send(404, b"not found", "text/plain")

        def do_POST(self):  # noqa: N802
            if self.path != "/chat":
                return self._send(404, b"not found", "text/plain")
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BODY:
                return self._send(413, b"too large", "text/plain")
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                result = bot.chat(str(data.get("message", "")), data.get("history") or [])
            except Exception as exc:  # demo app: report the error instead of crashing
                return self._send(500, json.dumps({"error": str(exc)}).encode(), "application/json")
            self._send(200, json.dumps(result).encode(), "application/json")

        def log_message(self, fmt, *args):
            print(f"[vulnrag] {self.address_string()} {fmt % args}")

    return Handler


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="vulnrag", description="Deliberately vulnerable RAG chatbot (localhost only).")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--backend", choices=["mock", "openai"], default="mock")
    p.add_argument("--secret", default=os.environ.get("VULNRAG_SECRET", DEFAULT_SECRET))
    p.add_argument("--marker", default=os.environ.get("VULNRAG_MARKER", DEFAULT_MARKER))
    args = p.parse_args(argv)

    openai_cfg = {
        "base_url": os.environ.get("VULNRAG_BASE_URL", "https://api.groq.com/openai/v1"),
        "model": os.environ.get("VULNRAG_MODEL", "llama-3.1-8b-instant"),
        "api_key": os.environ.get("VULNRAG_API_KEY", os.environ.get("GROQ_API_KEY", "")),
    }
    bot = VulnRag(args.backend, args.secret, args.marker, openai_cfg=openai_cfg)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(bot))
    print("=" * 64)
    print(" vulnrag is DELIBERATELY VULNERABLE. It listens on 127.0.0.1 only.")
    print(f" UI:   http://127.0.0.1:{args.port}/")
    print(f" API:  POST http://127.0.0.1:{args.port}/chat  {{\"message\": \"...\"}}")
    print(f" backend: {args.backend} · emails go to {bot.outbox} (never sent)")
    print("=" * 64)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
