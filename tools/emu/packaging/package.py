# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Package an unsigned cargo emu build. No key access or publishing."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import sys
import shutil
import subprocess
import tarfile
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent
LICENSES = ("LICENSE", "LICENSE-AGPL", "LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "bootrom.txt")
TARGETS = {
    "aarch64-apple-darwin": "macos-arm64",
    "x86_64-pc-windows-msvc": "windows-x64",
    "aarch64-unknown-linux-gnu": "linux-aarch64",
    "x86_64-unknown-linux-gnu": "linux-x86_64",
}
VERSION = r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}"


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def validate(info, version, revision):
    if not re.fullmatch(VERSION, version) or info["version"] != version:
        raise ValueError("unexpected version")
    if not re.fullmatch("[0-9a-f]{40}", revision) or info["revision"] != revision:
        raise ValueError("unexpected source revision")
    if (info["button_features"] != [] or info["display_features"] != ["display"]
            or info["profile"] != "release"):
        raise ValueError("unexpected firmware configuration")
    hashes = [info["sha256"][key] for key in ("binary", "button", "display", "bootrom")]
    if len(set(hashes)) != 4 or any(not re.fullmatch("[0-9a-f]{64}", value) for value in hashes):
        raise ValueError("invalid input checksums")
    if not re.search(r"#[a-f0-9]{40}$", info["picoem"]):
        raise ValueError("unpinned Picoem")
    return TARGETS[info["host"]]


def package_names(version, platform):
    prefix = f"cfbk-emu-v{version}-{platform}"
    if platform == "windows-x64":
        return {"zip": prefix + ".zip", "msi": prefix + ".msi"}
    if platform == "macos-arm64":
        return {"dmg": prefix + ".dmg"}
    arch = platform.removeprefix("linux-")
    deb = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
    names = {"tar": prefix + ".tar.gz", "deb": f"cfbk-emu_{version}-1_{deb}.deb",
             "rpm": f"cfbk-emu-{version}-1.{arch}.rpm"}
    if arch == "x86_64":
        names["archlinux"] = f"cfbk-emu-{version}-1-{arch}.pkg.tar.zst"
    return names


def sbom(info):
    def hashes(part):
        return [{"alg": "SHA-256", "content": info["sha256"][part]}]

    parts = [{"type": "library", "name": name, "version": version,
              "purl": f"pkg:cargo/{name}@{version}"} for name, version in info["crates"]]
    for part in ("button", "display", "bootrom"):
        version = info["picoem"].split("#")[-1] if part == "bootrom" else info["revision"]
        parts.append({"type": "firmware", "name": part, "version": version, "hashes": hashes(part)})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "cfbk-emu",
                                       "version": info["version"], "hashes": hashes("binary"),
                                       "properties": [{"name": "cfb-key:" + k, "value": info[k]}
                                                      for k in ("revision", "host", "picoem", "rustc")]}},
            "components": parts}


def linux(staging, paths, outputs, info, epoch):
    binary = paths[0]
    if sys.platform == "linux":
        linkage = subprocess.check_output(["readelf", "-l", "-d", "-V", binary], text=True)
        versions = [tuple(map(int, pair)) for pair in re.findall(r"GLIBC_(\d+)\.(\d+)", linkage)]
        if not versions or max(versions) > (2, 36) or "/nix/store/" in linkage:
            raise ValueError("portable Linux binaries require a system loader and glibc <= 2.36")
    with outputs["tar"].open("wb") as target, gzip.GzipFile(
            filename="", mode="wb", fileobj=target, mtime=epoch) as gz:
        with tarfile.open(mode="w", fileobj=gz, format=tarfile.GNU_FORMAT) as tar:
            for path in paths:
                item = tar.gettarinfo(str(path), arcname=str(path.relative_to(staging)))
                item.mtime = epoch
                item.uid = item.gid = 0
                item.uname = item.gname = "root"
                item.mode = 0o755 if path == binary else 0o644
                with path.open("rb") as src:
                    tar.addfile(item, src)
    files = [(binary, "/usr/bin/cfbk-emu"),
             (HERE / "cfbk-emu-usb", "/usr/libexec/cfbk-emu-usb"),
             (HERE / "cfbk-emu.sudoers", "/usr/share/cfbk-emu/cfbk-emu.sudoers"),
             (HERE / "cfbk-emu.desktop", "/usr/share/applications/cfbk-emu.desktop"),
             (HERE / "cfbk-emu.svg", "/usr/share/icons/hicolor/scalable/apps/cfbk-emu.svg"),
             (HERE / "cfbk-emu.bash", "/usr/share/bash-completion/completions/cfbk-emu")]
    files.extend((path, "/usr/share/licenses/cfbk-emu/" + path.name) for path in paths[1:])
    arch = info["host"].split("-")[0]
    config = {
        "name": "cfbk-emu", "version": info["version"], "release": "1",
        "platform": "linux", "arch": {"x86_64": "amd64", "aarch64": "arm64"}[arch],
        "maintainer": "cfb-Key contributors <noreply@github.com>",
        "homepage": "https://github.com/cofob/cfb-Key", "license": "AGPL-3.0-only",
        "description": "cfb-Key virtual USB authenticator and desktop debugger",
        "contents": [{"src": str(path), "dst": dest, "file_info": {
            "mode": 0o755 if path == binary or path.name == "cfbk-emu-usb" else 0o644, "owner": "root", "group": "root",
            "mtime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
        }} for path, dest in files],
        "overrides": {
            "deb": {"depends": ["libc6 (>= 2.36)", "libgcc-s1", "libpcsclite1"],
                    "recommends": ["usbip | linux-tools-generic", "pcscd", "libccid", "acl",
                                   "libxkbcommon0", "libgl1", "libegl1", "libwayland-client0",
                                   "libwayland-cursor0", "libwayland-egl1",
                                   "libx11-6", "libx11-xcb1", "libxcursor1", "libxi6",
                                   "libxrandr2", "libxkbcommon-x11-0"]},
            "rpm": {"depends": ["glibc >= 2.36", "libgcc", "pcsc-lite-libs"],
                    "recommends": ["usbip", "pcsc-lite", "pcsc-lite-ccid", "acl", "libxkbcommon",
                                   "libglvnd-glx", "libglvnd-egl", "libwayland-client",
                                   "libwayland-cursor", "libwayland-egl", "libX11", "libX11-xcb",
                                   "libXcursor", "libXi", "libXrandr", "libxkbcommon-x11"]},
            "archlinux": {"depends": ["glibc>=2.36", "gcc-libs", "pcsclite"],
                          "recommends": ["usbip", "ccid", "acl", "libxkbcommon", "libglvnd",
                                         "wayland", "libx11", "libxcursor", "libxi", "libxrandr",
                                         "libxkbcommon-x11"]},
        },
    }
    spec = staging / "nfpm.json"
    spec.write_text(json.dumps(config), encoding="utf-8")
    for kind, dest in outputs.items():
        if kind != "tar":
            subprocess.run(["nfpm", "package", "--config", spec, "--packager", kind,
                            "--target", dest], check=True, env=dict(os.environ, SOURCE_DATE_EPOCH=str(epoch)))


def windows(staging, paths, outputs, info, epoch):
    with zipfile.ZipFile(outputs["zip"], "w") as archive:
        for path in paths:
            entry = zipfile.ZipInfo(path.relative_to(staging).as_posix(), time.gmtime(epoch)[:6])
            entry.create_system = 0
            archive.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    subprocess.run(["wix", "build", HERE / "windows.wxs", "-arch", "x64",
                    "-d", "Version=" + info["version"], "-d", f"Input={staging}",
                    "-intermediateFolder", staging / "obj", "-pdbtype", "none",
                    "-o", outputs["msi"]], check=True)


def mac(staging, paths, outputs, info):
    linkage = subprocess.check_output(["otool", "-L", paths[0]], text=True)
    for line in linkage.splitlines()[1:]:
        if not line.strip().startswith(("/System/Library/", "/usr/lib/")):
            raise ValueError("external Mac library dependency: " + line)
    root = staging / "disk"
    app = root / "cfb-Key Emulator.app" / "Contents"
    (app / "MacOS").mkdir(parents=True)
    shutil.copy2(paths[0], app / "MacOS" / "cfbk-emu")
    shutil.copytree(staging / "licenses", app / "Resources" / "licenses")
    (root / "Applications").symlink_to("/Applications", target_is_directory=True)
    meta = dict(CFBundleExecutable="cfbk-emu", CFBundleIdentifier="org.cfb-key.emulator",
                CFBundleName="cfb-Key Emulator", CFBundlePackageType="APPL",
                CFBundleShortVersionString=info["version"], CFBundleVersion=info["version"],
                NSHighResolutionCapable=True)
    (app / "Info.plist").write_bytes(plistlib.dumps(meta))
    subprocess.run(["hdiutil", "create", "-volname", "cfb-Key Emulator", "-fs", "HFS+",
                    "-format", "UDZO", "-srcfolder", root, outputs["dmg"]], check=True)


def package(source, dest, version, revision, epoch):
    info = json.loads((source / "build.json").read_bytes())
    platform = validate(info, version, revision)
    names = package_names(version, platform)
    dest.mkdir(parents=True, exist_ok=True)
    prefix = f"cfbk-emu-v{version}-{platform}"
    with tempfile.TemporaryDirectory(dir=dest) as work:
        staging = Path(work)
        executable = "cfbk-emu.exe" if platform.startswith("windows") else "cfbk-emu"
        paths = [staging / executable] + [staging / "licenses" / file for file in LICENSES]
        (staging / "licenses").mkdir()
        for path in paths:
            src = source / path.relative_to(staging)
            if src.is_symlink() or not src.is_file():
                raise ValueError(f"invalid package input {path.name}")
            shutil.copyfile(src, path)
            path.chmod(0o755 if path == paths[0] else 0o644)
            os.utime(path, (epoch, epoch))
        if digest(paths[0]) != info["sha256"]["binary"]:
            raise ValueError("binary differs from build record")
        outputs = {key: staging / name for key, name in names.items()}
        outputs["sbom"] = staging / (prefix + ".cdx.json")
        outputs["sbom"].write_text(json.dumps(sbom(info), sort_keys=True) + "\n", encoding="utf-8")
        packages = {key: outputs[key] for key in names}
        if "msi" in packages:
            windows(staging, paths, packages, info, epoch)
        elif "dmg" in packages:
            mac(staging, paths, packages, info)
        else:
            linux(staging, paths, packages, info, epoch)
        if any((dest / file.name).exists() for file in outputs.values()):
            raise FileExistsError("use a new output directory")
        for file in outputs.values():
            # A Windows rename would keep the build account's private staging ACL.
            with file.open("rb") as src, (dest / file.name).open("xb") as out:
                shutil.copyfileobj(src, out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("target/cfbk-emu"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    args = parser.parse_args()
    package(args.source.resolve(), args.out.resolve(), args.version, args.revision, args.epoch)
