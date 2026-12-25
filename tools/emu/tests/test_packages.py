# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Exercise the unsigned release gate without network, credentials or hardware."""

from pathlib import Path
import json
import subprocess
import sys
import tarfile
import zipfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))
import package
import release
sys.path.pop(0)

REVISION = "a" * 40
VERSION = "0.0.0"


def info(host):
    return {"version": VERSION, "revision": REVISION, "host": host, "profile": "release",
            "button_features": [], "display_features": ["display"], "rustc": "test",
            "picoem": "git+test#" + "1" * 40, "crates": [["cfbk-fido", "0.1.0"]],
            "sha256": {name: str(i) * 64 for i, name in enumerate(
                ("button", "display", "bootrom", "binary"))}}


@pytest.fixture
def artifacts(tmp_path):
    root = tmp_path / "inputs"
    root.mkdir()
    for name in release.expected(VERSION):
        (root / name).write_bytes(b"test")
    for suffix, name in (("", "firmware"), ("-nonsecure", "firmware-ns")):
        (root / f"cfb-key-v{VERSION}-sbom{suffix}.cdx.json").write_text(json.dumps({
            "bomFormat": "CycloneDX", "metadata": {"component": {"name": name}}}))
    for host, platform in package.TARGETS.items():
        data = info(host)
        exe = tmp_path / "exe"
        exe.write_bytes(host.encode())
        data["sha256"]["binary"] = package.digest(exe)
        (root / f"cfbk-emu-v{VERSION}-{platform}.cdx.json").write_text(json.dumps(package.sbom(data)))
        names = package.package_names(VERSION, platform)
        if "zip" in names:
            with zipfile.ZipFile(root / names["zip"], "w") as archive:
                archive.write(exe, "cfbk-emu.exe")
        if "tar" in names:
            with tarfile.open(root / names["tar"], "w:gz") as archive:
                archive.add(exe, "cfbk-emu")
    release.record(root, VERSION, REVISION)
    return root


def test_assembly_never_publishes_or_overwrites(artifacts, tmp_path):
    out = tmp_path / "dist"
    release.assemble([artifacts], out, VERSION, REVISION)
    assert len((out / "SHA256SUMS").read_text().splitlines()) == len(release.expected(VERSION))
    assert not list(out.glob("*sigstore*"))
    with pytest.raises(FileExistsError):
        release.assemble([artifacts], out, VERSION, REVISION)
    with pytest.raises(ValueError, match="duplicate"):
        release.index([artifacts, artifacts], VERSION, REVISION)
    with pytest.raises(ValueError, match="unexpected or missing"):
        release.index([artifacts], "0.0.1", REVISION)
    with pytest.raises(ValueError, match="revision in build record"):
        release.index([artifacts], VERSION, "b" * 40)
    assert not (out / release.RECORD).exists()
    (artifacts / release.RECORD).unlink()
    with pytest.raises(ValueError, match="missing build record"):
        release.assemble([artifacts], tmp_path / "second", VERSION, REVISION)


@pytest.mark.parametrize("failure", ["omitted", "revision", "binary", "extra", "images"])
def test_failed_platform_stops_the_whole_set(artifacts, tmp_path, failure):
    bom = next(artifacts.glob("*windows*.cdx.json"))
    data = json.loads(bom.read_bytes())
    if failure == "omitted":
        next(artifacts.glob("*.msi")).unlink()
    elif failure == "revision":
        data["metadata"]["component"]["properties"][0]["value"] = "b" * 40
    elif failure == "images":
        data["components"][-1]["version"] = "c" * 40
    elif failure == "extra":
        (artifacts / "user-file").write_bytes(b"extra")
    else:
        data["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
    bom.write_text(json.dumps(data))
    if failure in ("revision", "binary", "images"):
        (artifacts / release.RECORD).unlink()
        release.record(artifacts, VERSION, REVISION)
    with pytest.raises(ValueError):
        release.assemble([artifacts], tmp_path / "dist", VERSION, REVISION)
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("suffix", [".uf2", ".dmg", ".msi", ".deb", ".rpm", ".pkg.tar.zst"])
def test_changed_job_output_is_refused_before_assembly(artifacts, tmp_path, suffix):
    next(artifacts.glob("*" + suffix)).write_bytes(b"other build")
    with pytest.raises(ValueError, match="build record"):
        release.assemble([artifacts], tmp_path / "dist", VERSION, REVISION)
    assert not (tmp_path / "dist").exists()


def test_refuse_automatically_confirmed_firmware():
    data = info(next(iter(package.TARGETS)))
    data["button_features"] = ["no-touch"]
    with pytest.raises(ValueError, match="configuration"):
        package.validate(data, VERSION, REVISION)


def test_comparison_checks_executable_digest_even_when_installer_changes(artifacts, tmp_path):
    a, b = tmp_path / "first", tmp_path / "second"
    for folder in (a, b):
        folder.mkdir()
        for file in artifacts.glob("*windows-x64*"):
            (folder / file.name).write_bytes(file.read_bytes())
    next(b.glob("*.msi")).write_bytes(b"new package code")
    release.compare(a, b, VERSION, REVISION)
    with pytest.raises(ValueError, match="wrong build"):
        release.compare(a, b, VERSION, "b" * 40)
    sbom = next(b.glob("*.cdx.json"))
    changed = json.loads(sbom.read_bytes())
    changed["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
    sbom.write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="non-reproducible"):
        release.compare(a, b, VERSION, REVISION)


def test_verification_pins_the_tag_repository_and_workflow(artifacts, tmp_path, monkeypatch):
    folder = tmp_path / "dist"
    release.assemble([artifacts], folder, VERSION, REVISION)
    file = next(folder.glob("*.deb"))
    with pytest.raises(ValueError, match="missing release evidence"):
        release.verify_download(file, VERSION, REVISION)
    for name in ("SHA256SUMS.sigstore.json", "cfb-key-v0.0.0.intoto.jsonl"):
        (folder / name).write_bytes(b"fixture")
    calls = []

    def command(args, *, check):
        assert check
        calls.append(args)

    monkeypatch.setattr(subprocess, "run", command)
    release.verify_download(file, VERSION, REVISION)
    cosign, gh = calls
    assert "https://github.com/cofob/cfb-Key/.github/workflows/release-build.yml@refs/tags/v0.0.0" in cosign
    for args in calls:
        assert "cofob/cfb-Key" in args and "refs/tags/v0.0.0" in args
    assert gh[gh.index("--source-digest") + 1] == REVISION
    assert gh[gh.index("--signer-workflow") + 1] == release.WORKFLOW
    file.write_bytes(b"changed")
    with pytest.raises(ValueError, match="signed checksums"):
        release.verify_download(file, VERSION, REVISION)
    assert len(calls) == 3


def test_common_release_requires_provenance_for_firmware_and_packages(artifacts, tmp_path, monkeypatch):
    folder = tmp_path / "dist"
    release.assemble([artifacts], folder, VERSION, REVISION)
    with pytest.raises(ValueError, match="incomplete"):
        release.verify_set(folder, VERSION, REVISION)
    for name in ("SHA256SUMS.sigstore.json", "cfb-key-v0.0.0.intoto.jsonl"):
        (folder / name).write_bytes(b"fixture")
    subjects = []

    def command(args, *, check):
        assert check
        if args[0] == "gh":
            subjects.append(args[3].name)

    monkeypatch.setattr(subprocess, "run", command)
    release.verify_set(folder, VERSION, REVISION)
    assert sorted(subjects) == sorted(release.expected(VERSION))
    assert len(subjects) == 32
    with pytest.raises(ValueError, match="version"):
        release.verify_download(next(folder.glob("*.uf2")), "0.0.1", REVISION)
    sums = folder / "SHA256SUMS"
    sums.write_bytes(sums.read_bytes() * 2)
    with pytest.raises(ValueError, match="duplicate"):
        release.verify_set(folder, VERSION, REVISION)


@pytest.mark.parametrize("change", ["sums", "package", "extra", "revision", "digest"])
def test_signer_accepts_only_the_checked_job_output(artifacts, tmp_path, change):
    folder = tmp_path / "dist"
    release.assemble([artifacts], folder, VERSION, REVISION)
    sums = folder / "SHA256SUMS"
    expected = package.digest(sums)
    release.check_candidate(folder, VERSION, REVISION, expected)
    revision = REVISION
    if change == "sums":
        sums.write_bytes(sums.read_bytes()[1:])
    elif change == "package":
        next(folder.glob("*.msi")).write_bytes(b"other")
    elif change == "extra":
        (folder / "arch.sig").touch()
    elif change == "revision":
        revision = "f" * 40
    else:
        expected = "c" * 64
    with pytest.raises(ValueError):
        release.check_candidate(folder, VERSION, revision, expected)


@pytest.mark.parametrize("reason", ["wrong signer", "wrong repository", "wrong tag", "wrong revision"])
def test_failed_signature_or_provenance_stops_verification(artifacts, tmp_path, monkeypatch, reason):
    folder = tmp_path / "dist"
    release.assemble([artifacts], folder, VERSION, REVISION)
    for name in ("SHA256SUMS.sigstore.json", "cfb-key-v0.0.0.intoto.jsonl"):
        (folder / name).write_bytes(b"fixture")
    flags = {
        "wrong signer": ("cosign", "--certificate-identity"),
        "wrong repository": ("cosign", "--certificate-github-workflow-repository"),
        "wrong tag": ("gh", "--source-ref"),
        "wrong revision": ("gh", "--source-digest"),
    }
    tool, flag = flags[reason]

    def reject(args, *, check):
        if args[0] == tool and flag in args and check:
            raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(subprocess, "run", reject)
    with pytest.raises(subprocess.CalledProcessError) as error:
        release.verify_set(folder, VERSION, REVISION)
    assert error.value.cmd[0] == tool


def test_tagged_notes_cover_both_products_for_an_emulator_only_change(tmp_path, monkeypatch):
    monkeypatch.setattr(release, "ROOT", tmp_path)
    log = tmp_path / "CHANGELOG.md"
    body = "### Firmware\n\nUnchanged.\n\n### Emulator\n\nFix USB import.\n"
    log.write_text(f"## [1.2.3] - 2026-12-24\n{body}\n## [1.2.2]\nEarlier changes.\n")
    assert release.notes("1.2.3") == body
    with pytest.raises(ValueError, match="missing"):
        release.notes("1.2.4")
    log.write_text("## [1.2.3]\n### Firmware\n\n### Emulator\nFix USB import.\n")
    with pytest.raises(ValueError, match="Firmware and Emulator"):
        release.notes("1.2.3")
