#!/usr/bin/env python3
"""A temporary, token-gated echo of what an App Platform container receives:
its TCP peer address and every request header, in order, duplicates kept.

It settles what DigitalOcean does not document (docs/DEPLOY.md, "Which address
the service sees"): which header carries the caller's address, whether a value
the caller sent survives, and which range the platform's router connects from.
Run it as its own throwaway app, never inside the service.

- Anything without the token answers 404, so nothing is exposed publicly.
  Send the token in an `X-Diag-Token` header; it is never echoed back.
- `/c/<token>` records a request, for probes that cannot set a header, such as
  check-host.net; `GET /captured` with the token header returns what was
  recorded. At most 200 records, in memory only, gone when the app is deleted.
- Nothing is logged: not requests, not errors.
- An hour after start it answers 404 to everything except `/livez`, in case
  the app outlives its purpose.

Standard library only, so it runs on the stock `python:3.12-alpine` image with
DIAG_TOKEN set. It listens on 8080.
"""
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ["DIAG_TOKEN"].strip().encode("ascii")
CAPTURE_PREFIX = "/c/" + TOKEN.decode("ascii")
EXPIRES = time.time() + 3600
captured = []
lock = threading.Lock()


def snapshot(handler):
    return {
        "t": round(time.time(), 3),
        "method": handler.command,
        "path": handler.path.split("?", 1)[0].replace(TOKEN.decode("ascii"), "<token>"),
        "peer": handler.client_address[0],
        "headers": [
            [k.lower(), v]
            for k, v in handler.headers.items()
            if k.lower() != "x-diag-token"
        ],
    }


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # no request logging at all
        pass

    def reply(self, code, body=b"", ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        if 0 < length <= 65536:
            self.rfile.read(length)
        if self.path == "/livez":
            return self.reply(200, b"ok")
        if time.time() > EXPIRES:
            return self.reply(404)
        if self.path.startswith(CAPTURE_PREFIX):
            with lock:
                if len(captured) < 200:
                    captured.append(snapshot(self))
            return self.reply(200, b"captured")
        supplied = (self.headers.get("x-diag-token") or "").strip().encode("latin-1", "replace")
        if not hmac.compare_digest(supplied, TOKEN):
            return self.reply(404)
        if self.path == "/captured":
            with lock:
                body = json.dumps(captured).encode()
            return self.reply(200, body, "application/json")
        return self.reply(200, json.dumps(snapshot(self)).encode(), "application/json")

    do_GET = do_HEAD = do_POST = handle_any


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
