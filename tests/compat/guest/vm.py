# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""QEMU invocation shared by the USB regression fixtures."""

from pathlib import Path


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
