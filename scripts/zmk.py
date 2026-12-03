#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Fetch and build the pinned ZMK sources for the Piantor profile."""

import argparse
import os
import re
import pathlib
import shutil
import struct
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONFIG = ROOT / "firmware/zmk"
WORKSPACE = ROOT / "target/zmk-workspace"


def fetch():
    sources = tomllib.loads((CONFIG / "sources.toml").read_text())["source"]
    WORKSPACE.mkdir(parents=True, exist_ok=True)
    for source in sources:
        destination = WORKSPACE / source["path"]
        marker = destination / ".rsk-revision"
        if marker.is_file() and marker.read_text().strip() == source["revision"]:
            continue
        if destination.exists():
            raise SystemExit(f"unverified source directory: {destination}; move it aside first")
        url = f'https://api.github.com/repos/{source["repository"]}/tarball/{source["revision"]}'
        print(f'Fetching {source["repository"]}@{source["revision"]}', flush=True)
        with tempfile.TemporaryDirectory(dir=WORKSPACE) as temporary:
            request = urllib.request.Request(url, headers={"User-Agent": "RS-Key ZMK build"})
            with urllib.request.urlopen(request, timeout=120) as response:
                with tarfile.open(fileobj=response, mode="r|gz") as archive:
                    for entry in archive:
                        parts = pathlib.PurePosixPath(entry.name).parts[1:]
                        if parts:
                            entry.name = str(pathlib.PurePosixPath(*parts))
                            archive.extract(entry, temporary, filter="data")
            pathlib.Path(temporary, ".rsk-revision").write_text(source["revision"] + "\n")
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(temporary, destination)
    for patch in sorted((CONFIG / "patches").glob("*.patch")):
        cwd = WORKSPACE / patch.stem.split("-", 1)[0]
        if subprocess.run(["git", "apply", "--reverse", "--check", str(patch)], cwd=cwd,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            subprocess.run(["git", "apply", str(patch)], cwd=cwd, check=True)


def build_abi(directory):
    constants = [
        ("crates/rsk-keyboard/src/bridge.rs", "RSK_BOARD_", None),
        ("crates/rsk-usb/src/usb_abi.rs", "RSK_USB_", {"EPOCH", "KEYBOARD_STATE"}),
        ("crates/rsk-usb/src/worker_abi.rs", "RSK_", {"PENDING", "INVALID"}),
    ]
    header = ["/* SPDX-License-Identifier: AGPL-3.0-only */", "/* Copyright (C) 2026 RS-Key contributors */", "#pragma once", "#include <stdint.h>"]
    for path, prefix, selected in constants:
        text = (ROOT / path).read_text()
        for name, kind, value in re.findall(r"pub const (\w+): (u8|u32|u64|usize) = ([^;]+);", text):
            if selected is not None and name not in selected:
                continue
            expression = value.replace("_", "").replace("u32::MAX", "UINT32_MAX")
            if kind == "u64" and re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", expression):
                expression = f"UINT64_C({expression})"
            header.append(f"#define {prefix}{name} ({expression})")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "rsk_abi.h").write_text("\n".join(header) + "\n")


def verify_nonsecure(binary, elf, origin, ram_origin, ram_bytes):
    data = binary.read_bytes()
    if not 8 <= len(data) <= 256 * 1024:
        raise ValueError("ZMK image exceeds its code partition")
    stack, entry = struct.unpack_from("<II", data)
    if not ram_origin < stack <= ram_origin + ram_bytes or stack % 8:
        raise ValueError("ZMK initial stack is outside Non-secure RAM")
    if not entry & 1 or not origin <= entry & ~1 < origin + len(data):
        raise ValueError("ZMK reset vector is outside its code image")
    symbols = subprocess.check_output(["arm-none-eabi-nm", "--defined-only", str(elf)], text=True)
    vectors = [int(line.split()[0], 16) for line in symbols.splitlines() if line.split()[-1:] == ["_vector_start"]]
    if vectors != [origin]:
        raise ValueError("ZMK link address does not match the Secure launch address")
    print(f"Validated Core1 NS image: {len(data)} bytes at {origin:#x}, stack {stack:#x}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["fetch", "right", "left"])
    args = parser.parse_args()
    if args.action == "fetch":
        fetch()
        return
    modules = [WORKSPACE / item["path"] for item in tomllib.loads((CONFIG / "sources.toml").read_text())["source"] if item["path"].startswith("modules/")]
    modules.append(CONFIG / "module")
    left = args.action == "left"
    build = pathlib.Path(os.environ.get("RSK_ZMK_BUILD", ROOT / f"target/zmk-{args.action}"))
    build_abi(build / "abi")
    extra = []
    if left:
        memory = pathlib.Path(os.environ["RSK_TZ_NS_MEMORY"]).read_text()
        origin = int(re.search(r"FLASH : ORIGIN = (0x[0-9a-f]+)", memory)[1], 16)
        fragment = build / "memory.conf"
        build.mkdir(parents=True, exist_ok=True)
        fragment.write_text("# SPDX-License-Identifier: AGPL-3.0-only\n# Copyright (C) 2026 RS-Key contributors\n" +
                            f"CONFIG_FLASH_LOAD_OFFSET=0x{origin - 0x10000000:x}\nCONFIG_FLASH_LOAD_SIZE=0x40000\n")
        extra = [f"-DBOARD_ROOT={CONFIG / 'module'}",
                 f"-DRSK_NS_LIB={os.environ['RSK_ZMK_NS_LIB']}",
                 f"-DRSK_TZ_IMPLIB={os.environ['RSK_TZ_IMPLIB']}"]
        conf = f"{CONFIG / 'config/piantor.conf'};{CONFIG / 'config/left.conf'};{fragment}"
    else:
        extra = [f"-DEXTRA_DTC_OVERLAY_FILE={CONFIG / 'config/piantor.overlay'}"]
        conf = str(CONFIG / 'config/right.conf')
    subprocess.run([
        "cmake", "-GNinja", "-S", str(WORKSPACE / "zmk/app"), "-B", str(build),
        f"-DZEPHYR_BASE={WORKSPACE / 'zephyr'}",
        f"-DZephyr_DIR={WORKSPACE / 'zephyr/share/zephyr-package/cmake'}",
        "-DBOARD=" + ("rskey_piantor/rp2350a/m33" if left else "rpi_pico2/rp2350a/m33/zmk"),
        "-DSHIELD=" + ("rskey_piantor_left" if left else "piantor_right"),
        f"-DZMK_CONFIG={CONFIG / 'config'}", f"-DKEYMAP_FILE={CONFIG / 'config/piantor.keymap'}",
        f"-DZEPHYR_MODULES={';'.join(map(str, modules))}",
        "-DEXTRA_CONF_FILE=" + conf,
        f"-DRSK_ABI_INCLUDE={build / 'abi'}",
        *extra,
    ], check=True)
    subprocess.run(["cmake", "--build", str(build), "--parallel"], check=True)
    if left:
        ram = re.search(r"RAM : ORIGIN = (0x[0-9a-f]+), LENGTH = ([0-9]+)K", memory)
        verify_nonsecure(build / "zephyr/zmk.bin", build / "zephyr/zmk.elf", origin, int(ram[1], 16), int(ram[2]) * 1024)
    else:
        subprocess.run(["picotool", "uf2", "convert", "-t", "elf",
                        str(build / "zephyr/zmk.elf"), str(build / "zephyr/zmk.uf2")], check=True)


if __name__ == "__main__":
    main()
