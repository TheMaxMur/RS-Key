# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Exercise the product ZMK build path and reject broken NS boot images."""

import pathlib
import struct
import subprocess
import sys

import pytest

import zmk

ORIGIN = 0x10E2F000
RAM = 0x20060000


@pytest.fixture
def image(tmp_path):
    assembly = tmp_path / "entry.s"
    assembly.write_text("""/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */
.syntax unified
.cpu cortex-m33
.thumb
.section .vectors,"a"
.global _vector_start
_vector_start:
.word 0x20061000
.word entry + 1
.section .text,"ax"
entry: b entry
""")
    script = tmp_path / "memory.ld"
    script.write_text(f"""/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */
SECTIONS {{ . = {ORIGIN:#x}; .vectors : {{ *(.vectors) }} .text : {{ *(.text) }} }}
""")
    obj = tmp_path / "entry.o"
    elf = tmp_path / "zmk.elf"
    binary = tmp_path / "zmk.bin"
    subprocess.run(["arm-none-eabi-as", str(assembly), "-o", str(obj)], check=True)
    subprocess.run(["arm-none-eabi-ld", "-T", str(script), str(obj), "-o", str(elf)], check=True)
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", str(elf), str(binary)], check=True)
    return binary, elf


def test_boot_bounds_accept_the_linked_image_and_refuse_a_different_launch_address(image):
    binary, elf = image
    zmk.verify_nonsecure(binary, elf, ORIGIN, RAM, 128 * 1024)
    with pytest.raises(ValueError, match="reset vector|link address"):
        zmk.verify_nonsecure(binary, elf, ORIGIN - 4096, RAM, 128 * 1024)


@pytest.mark.parametrize("stack,entry", [(RAM, ORIGIN + 9), (RAM + 131080, ORIGIN + 9),
                                        (RAM + 4097, ORIGIN + 9), (RAM + 4096, ORIGIN + 8),
                                        (RAM + 4096, ORIGIN + 0x40001)])
def test_boot_bounds_reject_invalid_initial_registers(image, stack, entry):
    binary, elf = image
    data = binary.read_bytes()
    binary.write_bytes(struct.pack("<II", stack, entry) + data[8:])
    with pytest.raises(ValueError, match="stack|reset vector"):
        zmk.verify_nonsecure(binary, elf, ORIGIN, RAM, 128 * 1024)


def test_code_cannot_overwrite_the_settings_tail(image):
    binary, elf = image
    binary.write_bytes(binary.read_bytes() + bytes(256 * 1024))
    with pytest.raises(ValueError, match="code partition"):
        zmk.verify_nonsecure(binary, elf, ORIGIN, RAM, 128 * 1024)


def test_generated_c_abi_compiles_with_rust_protocol_values(tmp_path):
    zmk.build_abi(tmp_path)
    source = tmp_path / "abi.c"
    source.write_text("""/* SPDX-License-Identifier: AGPL-3.0-only */
/* Copyright (C) 2026 RS-Key contributors */
#include "rsk_abi.h"
_Static_assert(RSK_USB_KEYBOARD_STATE == 22, "keyboard ABI");
_Static_assert(RSK_BOARD_SETTINGS_BYTES == 65536, "settings boundary");
_Static_assert(RSK_PENDING == UINT32_MAX - 1, "pending sentinel");
_Static_assert(RSK_BOARD_RIGHT_MASK & (UINT64_C(1) << 35), "last thumb");
_Static_assert(!(RSK_BOARD_RIGHT_MASK & 1), "left key is not a right key");
""")
    subprocess.run(["cc", "-std=c11", "-c", str(source), "-o", str(tmp_path / "abi.o")], check=True)


def test_production_left_build_checks_the_resulting_image(tmp_path, monkeypatch, image):
    build = tmp_path / "build"
    (build / "zephyr").mkdir(parents=True)
    binary, elf = image
    (build / "zephyr/zmk.bin").write_bytes(binary.read_bytes())
    (build / "zephyr/zmk.elf").write_bytes(elf.read_bytes())
    memory = tmp_path / "memory.x"
    memory.write_text(f"FLASH : ORIGIN = {ORIGIN:#x}, LENGTH = 320K\nRAM : ORIGIN = {RAM:#x}, LENGTH = 128K\n")
    monkeypatch.setenv("RSK_ZMK_BUILD", str(build))
    monkeypatch.setenv("RSK_TZ_NS_MEMORY", str(memory))
    monkeypatch.setenv("RSK_ZMK_NS_LIB", "runtime.a")
    monkeypatch.setenv("RSK_TZ_IMPLIB", "secure.a")
    monkeypatch.setattr(sys, "argv", ["zmk.py", "left"])
    calls = []
    monkeypatch.setattr(zmk.subprocess, "run", lambda *args, **kwargs: calls.append(args[0]))
    def reject(*args):
        raise ValueError("injected invalid NS image")
    monkeypatch.setattr(zmk, "verify_nonsecure", reject)
    with pytest.raises(ValueError, match="injected invalid NS image"):
        zmk.main()
    assert len(calls) == 2
    assert "--build" in calls[1]
    assert "CONFIG_FLASH_LOAD_SIZE=0x40000\n" in (build / "memory.conf").read_text()
