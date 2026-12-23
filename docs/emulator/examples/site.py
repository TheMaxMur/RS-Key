# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""One disposable account on localhost. Requires python-fido2 2.x."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
from threading import Lock

from fido2.server import Fido2Server
from fido2.webauthn import (
    AuthenticationResponse, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity,
)


class Account:
    def __init__(self, origin, policy):
        rp = PublicKeyCredentialRpEntity(id="localhost", name="Local key test")
        self.server = Fido2Server(rp, verify_origin=lambda value: value == origin)
        self.policy = policy
        self.reset()

    def reset(self):
        self.key = self.pending = None
        self.signed_in = False

    def handle(self, path, data):
        if path == "/status":
            return {"registered": self.key is not None, "signedIn": self.signed_in}
        self.signed_in = False
        previous, self.pending = self.pending, None
        if path == "/reset":
            self.reset()
        elif path == "/register" and self.key is None:
            user = PublicKeyCredentialUserEntity(id=os.urandom(16), name="alice", display_name="Alice")
            options, state = self.server.register_begin(
                user, authenticator_attachment="cross-platform", user_verification=self.policy)
            self.pending = "/created", state
            return dict(options.public_key)
        elif path == "/login" and self.key:
            options, state = self.server.authenticate_begin([self.key], user_verification=self.policy)
            self.pending = "/asserted", state
            return dict(options.public_key)
        elif previous and previous[0] == path:
            if path == "/created":
                auth = self.server.register_complete(previous[1], data)
                if auth.credential_data is None:
                    raise ValueError("Missing credential")
                self.key = auth.credential_data
            else:
                reply = AuthenticationResponse.from_dict(data)
                self.server.authenticate_complete(previous[1], [self.key], reply)
                auth = reply.response.authenticator_data
                self.signed_in = True
            return {"UP": auth.is_user_present(), "UV": auth.is_user_verified()}
        elif path != "/logout":
            raise ValueError("Unexpected step")
        return {}


class Handler(BaseHTTPRequestHandler):
    def reply(self, body, mime, code=200):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/" or self.headers.get("Host") != self.server.host:
            return self.send_error(404)
        self.reply(Path(__file__).with_name("site.html").read_bytes(), "text/html")

    def do_POST(self):
        if (self.headers.get("Origin") != "http://" + self.server.host
                or self.headers.get("Host") != self.server.host
                or self.headers.get_content_type() != "application/json"):
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size < 65536:
                raise ValueError("Invalid request length")
            data = json.loads(self.rfile.read(size))
            with self.server.lock:
                result = self.server.account.handle(self.path, data)
        except (ValueError, KeyError, TypeError, IndexError):
            self.reply(b'{"error":"Rejected"}', "application/json", 400)
        else:
            self.reply(json.dumps(result).encode(), "application/json")


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8765), Handler) as http:
        http.lock = Lock()
        http.host = "localhost:8765"
        policy = "required" if "--uv" in sys.argv else "discouraged"
        http.account = Account("http://" + http.host, policy)
        print("http://" + http.host, "UV", policy, flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
