# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""A loopback WebAuthn relying party for the guest's Firefox."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity

from .fido import require


def run(policy="discouraged"):
    with HTTPServer(("127.0.0.1", 0), Handler) as http, tempfile.TemporaryDirectory() as profile:
        url = f"http://localhost:{http.server_port}"
        rp = PublicKeyCredentialRpEntity(id="localhost", name="cfb-Key Lab")
        http.rp = Fido2Server(rp, verify_origin=lambda origin: origin == url)
        http.policy = policy
        http.step = "start"
        http.failure = None
        http.timeout = 1
        args = ["firefox", "--no-remote", "--headless", "--profile", profile, url]
        with subprocess.Popen(args) as firefox:
            try:
                deadline = time.monotonic() + 300
                while http.step != "done":
                    require(firefox.poll() is None, "Firefox exited during WebAuthn")
                    require(time.monotonic() < deadline, "Firefox timed out at " + http.step)
                    http.handle_request()
                    if http.failure:
                        raise http.failure
            finally:
                firefox.terminate()
                try:
                    firefox.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    firefox.kill()
    return dict(browser="firefox", registered=True, authenticated=True, policy=policy,
                registration_flags=http.registration, assertion_flags=http.assertion)


class Handler(BaseHTTPRequestHandler):
    def send(self, body, mime):
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.send(Path(__file__).with_name("webauthn.html").read_bytes(), "text/html")
        else:
            self.send_error(404)

    def do_POST(self):
        try:
            require(self.headers.get_content_type() == "application/json", "expected JSON")
            size = int(self.headers["Content-Length"])
            require(0 < size < 65536, "bad request size")
            body = json.loads(self.rfile.read(size))
            self.send(json.dumps(self.advance(body)).encode(), "application/json")
        except Exception as exc:
            self.server.failure = exc
            self.send_error(400)

    def advance(self, body):
        http = self.server
        if self.path == "/error":
            raise RuntimeError("Firefox: " + str(body)[:150])
        require(self.path == "/" + http.step, "unexpected WebAuthn step")
        if http.step == "start":
            user = PublicKeyCredentialUserEntity(id=os.urandom(16), name="lab", display_name="Lab")
            options, http.state = http.rp.register_begin(
                user, authenticator_attachment="cross-platform", user_verification=http.policy)
            http.step = "register"
            return dict(options.public_key)
        if http.step == "register":
            auth = http.rp.register_complete(http.state, body)
            http.registration = int(auth.flags)
            http.key = auth.credential_data
            options, http.state = http.rp.authenticate_begin([http.key], user_verification=http.policy)
            http.step = "authenticate"
            return dict(options.public_key)
        key = http.rp.authenticate_complete(http.state, [http.key], body)
        require(key.credential_id == http.key.credential_id, "unexpected browser credential")
        from fido2.webauthn import AuthenticationResponse
        http.assertion = int(AuthenticationResponse.from_dict(body).response.authenticator_data.flags)
        http.step = "done"
        return {}
