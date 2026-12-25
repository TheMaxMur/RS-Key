# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run installed, unmodified client programs against the guest's virtual HID."""

from base64 import b64encode
from contextlib import contextmanager
import os
import shutil
import socket
import time
from pathlib import Path
import subprocess
import tempfile

from .fido import require, RP

PREVIEW = Path("/etc/cfb-key-tests/preview")
PQC = ("mldsa44", "mldsa65", "mldsa87")


def tool(client, project, name):
    if client == "stable":
        return str(Path("/bin") / name)
    if client == "custom":
        return str(Path(os.environ["CFBK_TEST_PREFIX"]) / "bin" / name)
    return str(PREVIEW / project / "bin" / name)


def checked(*argv, data=b"", cwd=None):
    run = subprocess.run(argv, input=data, capture_output=True, timeout=120, cwd=cwd)
    if run.returncode:
        # Never include the process input, private key handles or PINs in a report.
        message = run.stderr.decode(errors="replace").strip().splitlines()
        reason = message[-1][:160] if message else f"exit {run.returncode}"
        raise RuntimeError(f"{Path(argv[0]).name} {argv[1]}: {reason}")
    return run.stdout


def blob():
    return b64encode(os.urandom(32))


def libfido2(path, client):
    cred = tool(client, "libfido2", "fido2-cred")
    assertion = tool(client, "libfido2", "fido2-assert")
    algorithms = ["es256"]
    if client == "preview" or (client == "custom" and
                               "COSE_MLDSA87" in Path("/opt/cfb-key-tests/include/fido/param.h").read_text()):
        algorithms.extend(PQC)
    with tempfile.TemporaryDirectory() as directory:
        public = Path(directory) / "key.pem"
        for alg in algorithms:
            params = b"\n".join([blob(), RP.encode(), b"lab", blob(), b""])
            attestation = checked(cred, "-M", path, alg, data=params)
            verified = checked(cred, "-V", alg, data=attestation)
            handle, _, key = verified.partition(b"\n")
            require(handle and b"PUBLIC KEY" in key, "missing credential or public key")
            public.write_bytes(key)
            request = b"\n".join([blob(), RP.encode(), handle, b""])
            answer = checked(assertion, "-G", path, data=request)
            checked(assertion, "-V", str(public), alg, data=answer)
    return {"algorithms": algorithms, "verified": True}


@contextmanager
def server(client, root):
    daemon = shutil.which(tool(client, "openssh", "sshd"))
    require(daemon, "missing sshd")
    config = root / "sshd_config"
    config.write_text(f"""ListenAddress 127.0.0.1
Port 2222
HostKey {root}/host
TrustedUserCAKeys {root}/ca.pub
AuthorizedKeysFile none
AllowUsers lab
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PidFile {root}/pid
""")
    (root / "known_hosts").write_bytes(b"[127.0.0.1]:2222 " + (root / "host.pub").read_bytes())
    with subprocess.Popen([daemon, "-D", "-e", "-f", config], cwd=root) as child:
        try:
            for _ in range(100):
                require(child.poll() is None, "sshd exited during startup")
                try:
                    with socket.create_connection(("127.0.0.1", 2222), timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("sshd did not start")
            yield
        finally:
            child.terminate()


def login(client, root, alg):
    ssh = tool(client, "openssh", "ssh")
    answer = checked(ssh, "-F", "/dev/null", "-p", "2222", "-i", alg,
                     "-oCertificateFile=" + alg + "-cert.pub", "-oIdentitiesOnly=yes",
                     "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
                     "-oUserKnownHostsFile=known_hosts", "lab@127.0.0.1", "/bin/id -un", cwd=root)
    require(answer.strip() == b"lab", "SSH certificate login failed")


def openssh(path, client):
    keygen = tool(client, "openssh", "ssh-keygen")
    types = ["ecdsa-sk", "ed25519-sk"]
    if client == "preview" or (client == "custom" and
                               b"mldsa87" in checked(tool(client, "openssh", "ssh"), "-Q", "key")):
        types.extend(a + "-sk" for a in PQC)
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        root = Path(directory)
        for name in ("ca", "host"):
            checked(keygen, "-q", "-t", "ed25519", "-N", "", "-f", name, cwd=root)
        with server(client, root):
            exercise_keys(root, path, client, keygen, types)
    return {"algorithms": types, "signatures": True, "certificates": True, "login": True}


def exercise_keys(root, path, client, keygen, types):
    for alg in types:
        checked(keygen, "-q", "-t", alg, "-N", "", "-O", "device=" + path,
                "-f", alg, cwd=root)
        checked(keygen, "-q", "-s", "ca", "-I", "cfb-key-tests", "-n", "lab",
                "-V", "-1m:+5m", alg + ".pub", cwd=root)
        message = os.urandom(32)
        (root / "message").write_bytes(message)
        checked(keygen, "-Y", "sign", "-n", "lab", "-f", alg, "message", cwd=root)
        (root / "allowed").write_bytes(b"lab " + (root / (alg + ".pub")).read_bytes())
        checked(keygen, "-Y", "verify", "-I", "lab", "-f", "allowed", "-n", "lab",
                "-s", "message.sig", data=message, cwd=root)
        (root / "message.sig").unlink()
        login(client, root, alg)
