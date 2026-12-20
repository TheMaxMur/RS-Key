# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run a local image in the disposable Linux guest."""

import copy
import json
import os
from pathlib import Path
import platform
import subprocess
import time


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
    reserved = ("RSK_LAB_",)
    task["env"] = [v for v in task.get("env", []) if not v.startswith(reserved)]
    nodes = interfaces.nodes if interfaces else {"RSK_LAB_HID": hid}
    task["env"].extend(f"{name}={path}" for name, path in nodes.items())
    if "RSK_LAB_READER" in os.environ:
        task["env"].append("RSK_LAB_READER=" + os.environ["RSK_LAB_READER"])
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
        task["env"].append("RSK_LAB_LIVE_HID=" + nodes["RSK_LAB_HID"])
        task["env"] = ["RSK_LAB_HID=" + hid if field.startswith("RSK_LAB_HID=") else field
                       for field in task["env"]]
    else:
        for path in nodes.values():
            bind(path, writable=True)
    bind("/run/pcscd")
    bind("/run/udev/data")
    if output:
        bind(str(output), "/artifacts", writable=True)
    if source:
        bind("/lab/source", "/input")
    return task["user"]


def invoke(argv, streams, number):
    start = time.monotonic()
    files = ("stdout", "stderr")
    offsets = {key: streams[key].tell() for key in files}
    code = subprocess.run(argv, **streams).returncode
    ranges = {key: [offsets[key], streams[key].tell()] for key in files}
    path = Path(f"/out/round-{number}")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(code=code, seconds=time.monotonic() - start, **ranges)))
    tmp.replace(path)
    return code


def run(request, hid, streams, reattach, interfaces):
    start = time.monotonic()
    entry = unpack("/lab/image.tar", request["transport"])
    path = Path("bundle/config.json")
    original = json.loads(path.read_bytes())
    status = 0
    for index in range(request["repeat"]):
        if index:
            hid = reattach(index, request["wait_pcsc"], request["usb"])
            from guest import discover
            interfaces.install(hid, discover("vhci_hcd", keyboard=True))
        output = Path("/out/files") if request["export"] else None
        config = copy.deepcopy(original)
        if request["repeat"] > 1:
            if output:
                output /= str(index + 1)
                output.mkdir()
            mount = Path("/scratch") / str(index)
            mount.mkdir()
            for name in ("work", "changes", "root"):
                (mount / name).mkdir()
            options = f"lowerdir=/scratch/bundle/rootfs,upperdir={mount}/changes,workdir={mount}/work"
            subprocess.run(["mount", "-t", "overlay", "overlay", "-o", options, mount / "root"], check=True)
            config["root"]["path"] = str(mount / "root")
        user = configure(config, hid, entry, request["argv"], output, request["input"], interfaces)
        config["process"]["env"].append("RSK_LAB_BACKEND=" + request["backend"])
        interfaces.grant(user)
        if output:
            output.chmod(0o777)
        path.write_text(json.dumps(config))
        result = invoke(["crun", "--cgroup-manager=disabled", "run", "-b", "bundle", "lab"],
                        streams, index + 1)
        status = status or result
        if request["repeat"] > 1:
            subprocess.run(["umount", mount / "root"], check=True)
            now = time.monotonic()
            streams["stderr"].write(f"run {index + 1}: exit {result} ({now - start:.2f}s)\n".encode())
            streams["stderr"].flush()
            start = now
    return status
