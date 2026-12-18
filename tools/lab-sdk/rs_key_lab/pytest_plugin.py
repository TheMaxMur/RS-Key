# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""pytest entry point. Only tests requesting a Lab fixture are parametrized."""

from pathlib import Path
import pytest

from . import Session


def pytest_addoption(parser):
    group = parser.getgroup("rs-key-lab")
    group.addoption("--rskey-backend", choices=("native", "picoem", "both"), default="native")
    group.addoption("--rskey-transport", choices=("usbip", "usbredir"), default="usbip")
    group.addoption("--rskey-manual", action="store_true")
    group.addoption("--rskey-pcsc", action="store_true")
    for option in ("store", "restore", "artifacts", "socket"):
        group.addoption("--rskey-" + option, type=Path)


def pytest_generate_tests(metafunc):
    if "rskey_session" in metafunc.fixturenames:
        config = metafunc.config
        backend = config.getoption("rskey_backend")
        transport = config.getoption("rskey_transport")
        values = ["native", "picoem"] if backend == "both" else [backend]
        metafunc.parametrize("rskey_session", values, indirect=True,
                             ids=[f"{name}-{transport}" for name in values])


@pytest.fixture
def rskey_session(request, tmp_path):
    options = request.config.option
    backend, transport = request.param, options.rskey_transport
    worker = getattr(request.config, "workerinput", {}).get("workerid", "main")
    name = f"{backend}-{transport}"
    request.node.user_properties.append(("rs-key-lab", name))
    if options.rskey_socket:
        if options.rskey_store or options.rskey_restore:
            raise pytest.UsageError("an attached session cannot own state")
        with Session.attach(options.rskey_socket) as session:
            if (session.backend, session.transport) != (backend, transport):
                pytest.fail(f"{name} requested, attached to {session.backend}-{session.transport}")
            status = session.device.status()
            if options.rskey_manual and "touch" not in status.capabilities.actions:
                pytest.fail(f"{name} does not support manual presence")
            if options.rskey_pcsc and not status.reader:
                pytest.fail(f"{name} has no PC/SC reader")
            yield session
        return
    if options.rskey_store and options.rskey_restore:
        raise pytest.UsageError("choose a reused store or a fresh copy of a snapshot")
    store = options.rskey_store / worker / name if options.rskey_store else None
    artifacts = (options.rskey_artifacts or tmp_path) / worker / name
    with Session(backend, transport, manual=options.rskey_manual, pcsc=options.rskey_pcsc,
                 store=store, restore=options.rskey_restore, artifacts=artifacts) as session:
        yield session


@pytest.fixture
def rskey(rskey_session):
    return rskey_session.device
