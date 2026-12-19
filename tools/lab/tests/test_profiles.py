# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Profile, build and snapshot contracts without hardware."""

import io
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import builds
import device
import lab
import preparation
from profiles import Profile


@pytest.fixture
def resources(tmp_path):
    binaries = {}
    for name in ("emu", "image", "rom", "displayImage"):
        path = tmp_path / name
        path.write_text(name)
        binaries[name] = str(path)
    return dict(binaries, supported=["strong-pin", "strict-up"], arch="x86_64", source="one",
                manifest={"version": "test"})


def profile(root, data):
    path = root / "key.toml"
    path.write_text("version = 1\n" + data)
    return ["--profile", str(path)]


@pytest.mark.parametrize("data", [
    "exec='command'", "[build]\nboard='unsupported'", "[build]\nfeatures=['../../other']",
    "[fido]\npin='test'", "[fido]\nalways_uv=1", "[fido]\nmin_pin_length=true",
    "[device]\npin={secret='pin'}", "[piv]\npin={secret='pin', value='test'}",
    "[openpgp]\nadmin_pin={secret='../../file'}", "[build]\nfeatures='strong-pin'",
])
def test_bad_profiles(tmp_path, data):
    with pytest.raises(ValueError):
        Profile.load(lab.parse(profile(tmp_path, data)))


def test_secrets_and_flags(tmp_path):
    options = profile(tmp_path, "[fido]\npin={secret='test-pin'}\n")
    item = Profile.load(lab.parse([*options, "--features", "strict-up,strong-pin,strict-up"]))
    assert item.features == ("strict-up", "strong-pin")
    private = tmp_path / "secret"
    private.write_text("test-pin='unused-fixture'")
    private.chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        item.resolve(private)
    private.chmod(0o600)
    assert item.resolve(private) == {"fido": {"pin": "unused-fixture"}}
    assert "unused-fixture" not in repr(item)
    private.write_text("test-pin=")
    with pytest.raises(ValueError, match="invalid TOML"):
        item.resolve(private)
    with pytest.raises(ValueError, match="choose"):
        Profile.load(lab.parse([*profile(tmp_path, "[build]\nfeatures=[]"), "--features", "strict-up"]))


def test_same_firmware_and_addressed_touch(tmp_path, resources):
    keys = [device.Device(resources, "picoem", lab.parse(flags), tmp_path, tmp_path)
            for flags in ([], ["--manual"])]
    for key in keys:
        assert key.command[key.command.index("--image") + 1] == resources["image"]
        assert "--touch" in key.command
    stream = [b'{"waiting":true,"request":3}', b'{"waiting":false,"request":3}']
    for key in keys:
        key.child = type("Child", (), dict(stdin=io.BytesIO(), stdout=stream))
        key.events(stream)
        assert key.child.stdin.getvalue() == (b"" if key.manual else b"touch 3\n")


def test_offline_cache(tmp_path, resources, monkeypatch):
    calls = []
    def build(res, spec, path):
        path.write_bytes(b"fixture")
        calls.append(spec)
    monkeypatch.setattr(builds, "compile_target", build)
    options = ["--backend", "both", "--cache", str(tmp_path / "cache")]
    args = lab.parse([*options, "--features", "strict-up,strong-pin", "build"])
    assert lab.run(args, resources) == 0
    args = lab.parse([*options, "--offline", "--features", "strong-pin,strict-up", "build"])
    assert lab.run(args, resources) == 0
    assert len(calls) == 2 and all(b["origin"] == "cache" for b in args.builds.values())
    with pytest.raises(ValueError, match="offline"):
        lab.run(args, dict(resources, source="other"))
    with pytest.raises(ValueError, match="unsupported"):
        lab.run(lab.parse(["--features", "bogus", "build"]), resources)


def test_both_prepared_before_any_client(tmp_path, resources, monkeypatch):
    options = profile(tmp_path, "[fido]\npin={secret='test'}")
    secret = tmp_path / "secrets.toml"
    secret.write_text("test='fixture-value'")
    secret.chmod(0o600)
    options.extend(["--backend", "both", "--secrets", str(secret)])
    events = []
    def run(key, args, image, out, res):
        events.append((key.backend, args.argv[-1] if args.argv else "test"))
        if hasattr(args, "setup"):
            assert args.input is None and not args.control
            (key.state / (key.backend + ".store")).write_bytes(b"data")
            if key.backend == "picoem":
                (key.state / "picoem.store.otp").write_bytes(b"otp")
        else:
            assert not (key.state / "setup.json").exists()
        return 0
    monkeypatch.setattr(lab, "session", run)
    assert lab.run(lab.parse([*options, "run", "--oci", str(secret)]), resources) == 0
    assert events == [(b, p) for b in ("native", "picoem") for p in ("apply", "verify")] + [
        ("native", "test"), ("picoem", "test")]
    target = tmp_path / "snapshot"
    assert lab.run(lab.parse([*options, "prepare", str(target)]), resources) == 0
    meta = (target / preparation.MANIFEST).read_text()
    assert "fixture-value" not in meta and len(json.loads(meta)["state"]) == 2
    (target / "picoem.store.otp").unlink()
    with pytest.raises(ValueError, match="incomplete"):
        lab.run(lab.parse(["--restore", str(target), "--backend", "both", "exec", "--", "true"]), resources)


def test_late_setup_failure_never_exports(tmp_path, resources, monkeypatch):
    def fail(res, args, settings, backend, seed, session):
        (seed / "native.store").write_bytes(b"done")
        if backend == "picoem":
            raise RuntimeError("guest lost")
    monkeypatch.setattr(preparation, "provision", fail)
    target = tmp_path / "failed"
    with pytest.raises(RuntimeError, match="guest lost"):
        lab.run(lab.parse([*profile(tmp_path, ""), "--backend", "both", "prepare", str(target)]), resources)
    assert not target.exists()
