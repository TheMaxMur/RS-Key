# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Build explicitly supplied client trees inside the disposable guest."""

import os
from pathlib import Path
import shutil
import subprocess

PREFIX = Path("/opt/lab")


def execute(root, *command):
    try:
        subprocess.run(command, cwd=root, check=True, timeout=3600)
    except subprocess.CalledProcessError:
        if (root / "config.log").is_file():
            lines = (root / "config.log").read_text(errors="replace").splitlines()
            for index in reversed(range(len(lines))):
                if " error:" in lines[index]:
                    print(*lines[index - 1:index + 3], sep="\n")
                    break
        raise


def prepare(project):
    tree = Path("/tmp") / project
    shutil.copytree(Path("/lab") / project, tree)
    for path in tree.rglob("*"):
        path.chmod(path.stat().st_mode | 0o200)
    return tree


def build(projects):
    prefix = str(PREFIX)
    if "libfido2" in projects:
        tree = prepare("libfido2")
        execute(tree, "cmake", "-S", ".", "-B", "build-lab",
                "-DCMAKE_INSTALL_PREFIX=" + prefix, "-DCMAKE_INSTALL_LIBDIR=lib",
                "-DCMAKE_INSTALL_RPATH=" + prefix + "/lib", "-DUSE_PCSC=OFF",
                "-DBUILD_STATIC_LIBS=OFF", "-DBUILD_EXAMPLES=OFF", "-DBUILD_TESTS=OFF", "-DBUILD_MANPAGES=OFF")
        execute(tree, "cmake", "--build", "build-lab", "--parallel", "2")
        execute(tree, "cmake", "--install", "build-lab")
        os.environ["PKG_CONFIG_PATH"] = prefix + "/lib/pkgconfig:" + os.environ["PKG_CONFIG_PATH"]
        os.environ["CPPFLAGS"] = "-I" + prefix + "/include"
        os.environ["LDFLAGS"] = f"-L{prefix}/lib -Wl,-rpath,{prefix}/lib"
    if "openssh" in projects:
        for flags, search in (("CPPFLAGS", "NIX_CFLAGS_COMPILE"), ("LDFLAGS", "NIX_LDFLAGS")):
            os.environ[flags] = os.environ.get(flags, "") + " " + os.environ[search]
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
