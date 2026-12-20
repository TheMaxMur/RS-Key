# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Own one authenticator and one disposable Linux host per run."""

from pathlib import Path
import json
import shutil
import sys
import time

from device import process
from link import read_reply
from results import Lost


def command(resources, work, port, arch):
    guest = Path(resources["guest"])
    model = "virt,gic-version=max" if arch == "aarch64" else "q35"
    network = "user,id=lab,restrict=on"
    if port is not None:
        network += f",guestfwd=tcp:10.0.2.100:3240-cmd:{resources['nc']} -N 127.0.0.1 {port}"
    return [
        resources["qemu"], "-machine", model, "-cpu", "max", "-accel", "tcg",
        "-m", "3072", "-smp", "2", "-nodefaults", "-no-reboot", "-display", "none",
        "-serial", "stdio", "-kernel", guest / "kernel", "-initrd", guest / "initrd",
        # A failed guest kernel must end the run even if a client is still waiting.
        "-append", (guest / "params").read_text().strip() + " oops=panic",
        "-drive", f"file={guest}/store.img,if=virtio,format=raw,readonly=on",
        "-virtfs", f"local,path={work}/input,mount_tag=input,security_model=none,readonly=on",
        "-virtfs", f"local,path={work}/output,mount_tag=output,security_model=none",
        "-device", "virtio-net-pci,netdev=lab",
        "-netdev", network,
    ]


def copy_source(source, destination):
    # Avoid exposing Git history, local build output or symlink targets.
    if source.resolve() in destination.resolve().parents:
        raise ValueError("the source tree contains the lab temporary directory")
    destination.mkdir()
    for path in source.iterdir():
        if path.name in (".git", "build", "target", ".env") or path.is_symlink():
            continue
        if path.is_dir():
            copy_source(path, destination / path.name)
        elif path.is_file():
            shutil.copy(path, destination / path.name)


def launch(resources, work, port, arch, request):
    args = command(resources, work, port, arch)
    if request["redir"]:
        args += ["-device", "qemu-xhci,id=labusb",
                 "-chardev", f"socket,id=key,path={work}/usb.sock",
                 "-device", "usb-redir,bus=labusb.0,chardev=key,id=labkey",
                 "-qmp", f"unix:{work}/qmp,server=on,wait=off"]
    if request["command"] == "run" or request["command"] == "guest" and request["input"]:
        disk = work / "scratch"
        with disk.open("xb") as stream:
            stream.truncate(12 << 30)
        args.extend(["-drive", f"file={disk},if=virtio,format=raw,cache=unsafe"])
    return args


def forward(root, name, stream):
    file = root / name
    if file.is_symlink() or not file.is_file():
        raise RuntimeError(f"missing guest {name}")
    with file.open("rb") as source:
        shutil.copyfileobj(source, stream)
    stream.flush()


def export(source, target):
    if source.is_symlink() or not source.is_dir():
        raise RuntimeError("invalid guest output directory")
    for path in source.iterdir():
        if path.is_symlink():
            raise RuntimeError("refusing link in exported artifacts")
        dest = target / path.name
        if path.is_dir():
            dest.mkdir()
            export(path, dest)
        elif path.is_file():
            with path.open("rb") as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst)
        else:
            raise RuntimeError("expected regular artifact files")


def boot(resources, device, args, image, out, control=None):
    work = device.work
    start = time.monotonic()
    incoming, output = work / "input", work / "output"
    incoming.mkdir()
    output.mkdir()
    (output / "files").mkdir()
    for module in ("guest.py", "handoff.py", "oci.py", "reader.py", "interfaces.py"):
        shutil.copyfile(Path(__file__).with_name(module), incoming / module)
    if hasattr(args, "setup"):
        shutil.copyfile(Path(__file__).with_name("provision.py"), incoming / "provision.py")
        (incoming / "setup.json").write_text(json.dumps(args.setup))
    if args.input:
        copy_source(args.input, incoming / "source")
    if image:
        shutil.copyfile(image, incoming / "image.tar")
    request = dict(command=args.command, backend=device.backend, transport=args.archive_format,
                   argv=args.argv, repeat=args.repeat, export=bool(out), input=bool(args.input),
                   redir=args.transport == "usbredir", wait_pcsc=args.wait_pcsc,
                   controlled=bool(control and control.enabled and args.repeat == 1),
                   otp_hid=args.otp_hid, usb=args.usb, capture=args.stack or args.panel)
    (incoming / "request.json").write_text(json.dumps(request))
    console = work / "console.log"
    terminal = args.command == "shell"
    cmd = launch(resources, work, device.usb, resources["arch"], request)
    with process(cmd, console, terminal=terminal) as vm:
        channel = None
        next_round = 1
        started = None if getattr(device, "display", False) else start
        while vm.poll() is None:
            control.check_process()
            if started is None and time.monotonic() - start > 180:
                raise TimeoutError("display guest setup timed out")
            if not terminal and started is not None and time.monotonic() - started > args.timeout:
                raise TimeoutError("guest command timed out")
            if next_round < args.repeat and (output / f"reset-{next_round}").exists():
                if device.live.trace:
                    from traces import Timeline
                    device.live.trace = Timeline(device.backend, args.transport, args.builds[device.backend])
                    args.traces.append(device.live.trace)
                device.restart(args.timeout, clean=True)
                (output / f"resume-{next_round}").touch(exist_ok=False)
                next_round += 1
            if next_round > 1 and (output / f"attached-{next_round - 1}").exists():
                if not device.live.attached:
                    device.live.connection(True, **read_reply(output / f"attached-{next_round - 1}"))
            if not (output / "go").exists() and (output / "ready").exists():
                device.live.connection(True, **read_reply(output / "ready"))
                if device.stack:
                    device.measure("begin")
                if started is None:
                    started = time.monotonic()
                (output / "go").touch(exist_ok=False)
                if args.command == "guest":
                    from handoff import Channel
                    channel = Channel(args.guest_channel, incoming, output, device.backend,
                                      args.transport, device.live.trace)
            if channel:
                channel.poll()
            if request["capture"] and (output / "capture").exists() and not (incoming / "captured").exists():
                device.capture(out)
                (incoming / "captured").touch(exist_ok=False)
            time.sleep(0.1)
    if args.command == "guest" and (not channel or not channel.closed):
        raise Lost("guest exited before the owner ended the session")
    result = output / "result.json"
    if vm.returncode or result.is_symlink() or not result.is_file() or result.stat().st_size > 65536:
        with console.open("rb") as stream:
            stream.seek(max(0, console.stat().st_size - 1000))
            raise Lost(f"guest shut down without a valid result (QEMU exit {vm.returncode}): " +
                       stream.read().decode(errors="replace"))
    reply = json.loads(result.read_text())
    if not isinstance(reply, dict) or type(reply.get("exit")) is not int or not 0 <= reply["exit"] <= 255:
        raise RuntimeError(reply.get("error", "invalid guest reply") if isinstance(reply, dict)
                           else "invalid guest reply")
    if not terminal:
        forward(output, "stdout", sys.stdout.buffer)
        forward(output, "stderr", sys.stderr.buffer)
    if request["capture"] and not (incoming / "captured").exists():
        raise Lost("guest shut down before diagnostic capture")
    if out:
        export(output / "files", out)
    return reply["exit"]
