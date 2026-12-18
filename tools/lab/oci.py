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


def configure(config, hid, entrypoint, args, output, source):
    task = config["process"]
    task["terminal"] = False
    if args:
        task["args"] = [*entrypoint, *args]
    if not task.get("args"):
        raise ValueError("the image needs a command")
    reserved = ("RSK_LAB_HID=", "RSK_LAB_BACKEND=", "RSK_LAB_READER=")
    task["env"] = [v for v in task.get("env", []) if not v.startswith(reserved)]
    task["env"].append("RSK_LAB_HID=" + hid)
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

    bind(hid, writable=True)
    bind("/run/pcscd")
    bind("/run/udev/data")
    if output:
        bind(str(output), "/artifacts", writable=True)
    if source:
        bind("/lab/source", "/input")
    return task["user"]


def run(request, hid, streams, reattach):
    start = time.monotonic()
    entry = unpack("/lab/image.tar", request["transport"])
    path = Path("bundle/config.json")
    original = json.loads(path.read_bytes())
    status = 0
    for index in range(request["repeat"]):
        if index:
            hid = reattach(index, request["wait_pcsc"])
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
        user = configure(config, hid, entry, request["argv"], output, request["input"])
        config["process"]["env"].append("RSK_LAB_BACKEND=" + request["backend"])
        os.chown(hid, user["uid"], user["gid"])
        if output:
            output.chmod(0o777)
        path.write_text(json.dumps(config))
        result = subprocess.run(["crun", "--cgroup-manager=disabled", "run", "-b", "bundle", "lab"],
                                **streams).returncode
        status = status or result
        if request["repeat"] > 1:
            subprocess.run(["umount", mount / "root"], check=True)
            now = time.monotonic()
            streams["stderr"].write(f"run {index + 1}: exit {result} ({now - start:.2f}s)\n".encode())
            streams["stderr"].flush()
            start = now
    return status
