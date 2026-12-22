# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run a local image in the disposable Linux guest."""

import json
import os
from pathlib import Path
import platform
import subprocess


def unpack(archive, transport):
    # Both the archive and its unpacked layers can exceed the guest's RAM.
    scratch = Path("/scratch")
    scratch.mkdir()
    subprocess.run(["mkfs.ext4", "-q", "-F", "/dev/vdb"], check=True)
    subprocess.run(["mount", "/dev/vdb", scratch], check=True)
    os.chdir(scratch)
    subprocess.run(["skopeo", "--tmpdir", str(scratch), "--insecure-policy", "copy",
                    f"{transport}:{archive}", "oci:layout:app"], check=True)
    metadata = json.loads(subprocess.check_output(
        ["skopeo", "inspect", "--config", "oci:layout:app"]))
    arch = {"aarch64": "arm64", "x86_64": "amd64"}[platform.machine()]
    if metadata["os"] != "linux" or metadata["architecture"] != arch:
        raise ValueError(f"expected linux/{arch} image")
    subprocess.run(["umoci", "unpack", "--image", "layout:app", "bundle"], check=True)
    return metadata["config"].get("Entrypoint") or []


def configure(config, hid, entrypoint, args, output, source, interfaces=None):
    task = config["process"]
    task["terminal"] = False
    if args:
        task["args"] = [*entrypoint, *args]
    if not task.get("args"):
        raise ValueError("the image needs a command")
    reserved = ("RSK_TEST_",)
    task["env"] = [v for v in task.get("env", []) if not v.startswith(reserved)]
    nodes = interfaces.nodes if interfaces else {"RSK_TEST_HID": hid}
    task["env"].extend(f"{name}={path}" for name, path in nodes.items())
    if "RSK_TEST_READER" in os.environ:
        task["env"].append("RSK_TEST_READER=" + os.environ["RSK_TEST_READER"])
    if task["user"]["uid"] == 0:
        # Privilege separation and nested user namespaces inside the guest.
        for group in ("bounding", "effective", "permitted"):
            caps = task["capabilities"][group]
            for cap in ("SYS_CHROOT", "SETUID", "SETGID", "SETFCAP", "CHOWN", "DAC_OVERRIDE", "FOWNER"):
                if "CAP_" + cap not in caps:
                    caps.append("CAP_" + cap)
    config["root"]["readonly"] = False

    def bind(path, dest=None, writable=False):
        config["mounts"].append({"type": "bind", "source": path, "destination": dest or path,
                                 "options": ["bind", "rw" if writable else "ro"]})

    if interfaces and interfaces.live:
        # Replace the default tmpfs in place, before its pts/shm submounts.
        dev, = [mount for mount in config["mounts"] if mount["destination"] == "/dev"]
        dev.update(type="bind", source=str(interfaces.view), options=["bind", "ro", "noexec", "nosuid"])
        bind(str(interfaces.directory))
        task["env"].append("RSK_TEST_LIVE_HID=" + nodes["RSK_TEST_HID"])
        task["env"] = ["RSK_TEST_HID=" + hid if field.startswith("RSK_TEST_HID=") else field
                       for field in task["env"]]
    else:
        for path in nodes.values():
            bind(path, writable=True)
    bind("/run/pcscd")
    bind("/run/udev/data")
    if output:
        bind(str(output), "/artifacts", writable=True)
    if source:
        bind("/fixture/source", "/input")
    return task["user"]


def run(request, hid, streams, interfaces):
    entry = unpack("/fixture/image.tar", request["transport"])
    path = Path("bundle/config.json")
    config = json.loads(path.read_bytes())
    output = Path("/out/files") if request["export"] else None
    user = configure(config, hid, entry, request["argv"], output, request["input"], interfaces)
    config["process"]["env"].append("RSK_TEST_BACKEND=" + request["backend"])
    interfaces.grant(user)
    if output:
        output.chmod(0o777)
    path.write_text(json.dumps(config))
    return subprocess.run(["crun", "--cgroup-manager=disabled", "run", "-b", "bundle", "client"],
                          **streams).returncode
