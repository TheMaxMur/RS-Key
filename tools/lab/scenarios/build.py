# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Build explicitly supplied client trees inside the disposable guest."""

import os
from pathlib import Path
import shlex
import shutil
import subprocess

PREFIX = Path("/opt/lab")


def execute(root, *command):
    subprocess.run(command, cwd=root, check=True, timeout=3600)


def prepare(project):
    tree = Path("/tmp") / project
    shutil.copytree(Path("/lab") / project, tree)
    for path in tree.rglob("*"):
        path.chmod(path.stat().st_mode | 0o200)
    return tree


def build(projects):
    prefix = str(PREFIX)
    libs = [arg[2:] for arg in shlex.split(os.environ["NIX_LDFLAGS"]) if arg.startswith("-L")]
    if "libfido2" in projects:
        libs.insert(0, prefix + "/lib")
        tree = prepare("libfido2")
        execute(tree, "cmake", "-S", ".", "-B", "build-lab",
                "-DCMAKE_INSTALL_PREFIX=" + prefix, "-DCMAKE_INSTALL_LIBDIR=lib",
                "-DCMAKE_INSTALL_RPATH=" + ";".join(libs), "-DUSE_PCSC=OFF",
                "-DBUILD_STATIC_LIBS=OFF", "-DBUILD_EXAMPLES=OFF", "-DBUILD_TESTS=OFF", "-DBUILD_MANPAGES=OFF")
        execute(tree, "cmake", "--build", "build-lab", "--parallel", "2")
        execute(tree, "cmake", "--install", "build-lab")
        os.environ["PKG_CONFIG_PATH"] = prefix + "/lib/pkgconfig:" + os.environ["PKG_CONFIG_PATH"]
        os.environ["CPPFLAGS"] = "-I" + prefix + "/include"
        execute(tree, prefix + "/bin/fido2-token", "-L")
    if "openssh" in projects:
        os.environ["CPPFLAGS"] = os.environ.get("CPPFLAGS", "") + " " + os.environ["NIX_CFLAGS_COMPILE"]
        os.environ["LDFLAGS"] = " ".join(f"-L{lib} -Wl,-rpath,{lib}" for lib in libs)
        tree = prepare("openssh")
        if not (tree / "configure").exists():
            execute(tree, "autoreconf", "-fi")
        execute(tree, "bash", "./configure", "--prefix=" + prefix,
                "--with-privsep-path=/var/empty", "--with-security-key-builtin=yes",
                "--with-default-path=/run/current-system/sw/bin")
        execute(tree, "make", "-j2", "ssh-keygen", "ssh", "sshd", "sshd-session",
                "sshd-auth", "ssh-sk-helper")
        for binary in ("ssh-keygen", "ssh", "sshd", "sshd-session", "sshd-auth", "ssh-sk-helper"):
            target = "libexec" if binary in ("sshd-session", "sshd-auth", "ssh-sk-helper") else "bin"
            (PREFIX / target).mkdir(parents=True, exist_ok=True)
            shutil.copy2(tree / binary, PREFIX / target / binary)
    os.environ["PATH"] = prefix + "/bin:" + os.environ["PATH"]
    os.environ["RSK_LAB_PREFIX"] = prefix
