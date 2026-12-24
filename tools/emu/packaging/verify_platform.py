# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Check platform signatures against an independently supplied publisher identity."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


def command(*args, **env):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, env=dict(os.environ, **{"LC_ALL": "C", **env})).stdout


def pin_key(output, fingerprint):
    primary = []
    pending = False
    for line in output.splitlines():
        fields = line.split(":")
        if fields[0] in ("pub", "sub"):
            pending = fields[0] == "pub"
        elif pending and fields[0] == "fpr":
            primary.append(fields[9])
            pending = False
    if not re.fullmatch(r"[A-F0-9]{40}(?:[A-F0-9]{24})?", fingerprint) or primary != [fingerprint]:
        raise ValueError("expected exactly one trusted primary key")


def linux(asset, key, fingerprint):
    with tempfile.TemporaryDirectory() as work:
        # An empty keyring excludes previously imported distribution keys.
        gpg = ["gpg", "--no-options", "--batch", "--homedir", work]
        public = Path(work) / "publisher.asc"
        public.write_bytes(key.read_bytes())
        pin_key(command(*gpg, "--with-colons", "--show-keys", public), fingerprint)
        if asset.suffix == ".rpm":
            rpm = ["rpmkeys", "--dbpath", work, "--define", "_keyring rpmdb"]
            command(*rpm, "--import", public)
            report = command(*rpm, "--define", "_pkgverify_level all", "--checksig", "--verbose", asset)
            if not re.search(r"^.*\bsignature\b.*:\s*OK\s*$", report, re.I | re.M):
                raise ValueError("no verified RPM signature")
        elif asset.name.endswith(".pkg.tar.zst"):
            signature = asset.with_name(asset.name + ".sig")
            if not signature.is_file() or signature.is_symlink():
                raise ValueError("missing detached package signature")
            command(*gpg, "--import", public)
            command(*gpg, "--no-auto-key-retrieve", "--verify", signature, asset)
        else:
            raise ValueError("expected RPM or Arch package")


def macos(dmg, team):
    if not re.fullmatch("[A-Z0-9]{10}", team):
        raise ValueError("expected a Developer ID team")
    requirement = ('anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] '
                   f'exists and certificate leaf[subject.OU] = "{team}"')
    verify = ["codesign", "--verify", "--strict", "-R=" + requirement]
    command(*verify, dmg)
    command("xcrun", "stapler", "validate", dmg)
    command("spctl", "--assess", "--type", "open", "--context", "context:primary-signature", dmg)
    with tempfile.TemporaryDirectory() as work:
        mount = Path(work) / "mount"
        command("hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, dmg)
        try:
            app = mount / "RS-Key Emulator.app"
            command(*verify, "--deep", app)
            if not re.search(r"flags=\S*\bruntime\b", command("codesign", "-dv", "--verbose=4", app)):
                raise ValueError("Hardened Runtime missing")
            command("spctl", "--assess", "--type", "execute", app)
        finally:
            command("hdiutil", "detach", mount)


def windows(msi, archive, installed, certificate):
    if not re.fullmatch("[A-F0-9]{64}", certificate):
        raise ValueError("expected SHA-256 of the publisher certificate")
    check = """
        $ErrorActionPreference = 'Stop'
        $s = Get-AuthenticodeSignature -LiteralPath $env:RSK_CHECK_FILE
        if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate) { throw 'Missing trusted signature or timestamp' }
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($s.SignerCertificate.RawData)
        if ([BitConverter]::ToString($hash).Replace('-', '') -ne $env:RSK_CERT) { throw 'Wrong publisher' }
    """
    with tempfile.TemporaryDirectory() as work, zipfile.ZipFile(archive) as source:
        if source.namelist().count("rsk-emu.exe") != 1:
            raise ValueError("expected one Windows executable")
        exe = Path(work) / "rsk-emu.exe"
        exe.write_bytes(source.read(exe.name))
        if exe.read_bytes() != installed.read_bytes():
            raise ValueError("installed EXE differs from ZIP")
        for path in (msi, exe, installed):
            command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check,
                    RSK_CHECK_FILE=str(path.resolve()), RSK_CERT=certificate)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="platform", required=True)
    rpm = sub.add_parser("linux")
    rpm.add_argument("asset", type=Path)
    rpm.add_argument("--key", type=Path, required=True)
    rpm.add_argument("--fingerprint", required=True)
    mac = sub.add_parser("macos")
    mac.add_argument("dmg", type=Path)
    mac.add_argument("--team", required=True)
    win = sub.add_parser("windows")
    win.add_argument("msi", type=Path)
    win.add_argument("archive", type=Path)
    win.add_argument("installed", type=Path)
    win.add_argument("--certificate", required=True)
    options = vars(parser.parse_args())
    run = {"linux": linux, "windows": windows, "macos": macos}[options.pop("platform")]
    try:
        run(**options)
    except subprocess.CalledProcessError as error:
        parser.error(error.stdout.strip() or f"{error.cmd[0]} refused the package")
