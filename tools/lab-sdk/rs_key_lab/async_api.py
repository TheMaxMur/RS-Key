# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Asyncio bindings. Blocking USB and socket operations run off the event loop."""

from __future__ import annotations

import asyncio
from functools import partial
import threading

from . import sync_api as sync
from .device import Capabilities, Event, LabError, Prompt, ProtocolError, StaleRequest, Status
from .session import Result, RunError

__all__ = ["Lab", "Environment", "after", "Capabilities", "Device", "Event", "LabError", "Locator", "Prompt", "ProtocolError",
           "Result", "Run", "RunError", "Session", "StaleRequest", "Status", "Subscription", "expect"]


from rs_key_emu.async_api import Device, Locator, Subscription, _call


class Run:
    def __init__(self, impl: sync.Run):
        self.impl = impl

    async def wait(self, timeout=None) -> list[Result]:
        return await _call(self.impl.wait, timeout, interrupt=self.impl.cancel)

    async def cancel(self):
        await _call(self.impl.cancel)


class Session:
    def __init__(self, *args, **options):
        self.impl = sync.Session(*args, **options)
        self.device = Device(self.impl.device)

    @classmethod
    async def attach(cls, socket):
        status = await Device(socket).status()
        return cls(status.capabilities.backend, status.capabilities.transport, socket=socket)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc, value, traceback):
        await _call(self.impl.__exit__, exc, value, traceback)

    async def close(self):
        await _call(self.impl.close)

    async def _start(self, method, *args, **kwargs):
        try:
            return Run(await _call(method, *args, **kwargs))
        except asyncio.CancelledError:
            await self.close()
            raise

    async def with_key(self, argv, **kwargs) -> Run:
        return await self._start(self.impl.with_key, argv, **kwargs)

    async def run(self, image, argv=(), **kwargs) -> Run:
        return await self._start(self.impl.run, image, argv, **kwargs)

    def guest(self, **kwargs):
        return Guest(self.impl.guest(**kwargs))

    async def exec_many(self, commands, **kwargs) -> Run:
        return await self._start(self.impl.exec_many, commands, **kwargs)

    async def exec(self, argv, **kwargs) -> Run:
        return await self._start(self.impl.exec, argv, **kwargs)

    async def snapshot(self, destination):
        await _call(self.impl.snapshot, destination)

    async def restore(self, source):
        await _call(self.impl.restore, source)

    async def build(self, **options):
        return await _call(self.impl.build, **options)

    async def prepare(self, destination, **options):
        await _call(self.impl.prepare, destination, **options)


def after(key: Device, event: str, action: str, **options) -> Subscription:
    return Subscription(partial(sync.after, key.impl, event, action, **options))


class Lab:
    def __init__(self, launcher="rs-key-lab"):
        self.launcher = launcher

    def session(self, **options):
        return Session(launcher=self.launcher, **options)

    def environment(self):
        return Environment(self.launcher)


class Guest:
    def __init__(self, impl):
        self.impl = impl

    async def __aenter__(self):
        await _call(self.impl.__enter__, interrupt=self.impl.cancel)
        return self

    async def __aexit__(self, *exc):
        await _call(self.impl.__exit__, *exc, interrupt=self.impl.cancel)

    async def exec(self, argv, **kwargs) -> Result:
        return await _call(self.impl.exec, argv, interrupt=self.impl.cancel, **kwargs)

    async def start(self, argv):
        pending = await _call(self.impl.start, argv, interrupt=self.impl.cancel)
        return Pending(pending)


class Pending:
    def __init__(self, impl):
        self.impl = impl

    async def wait(self, timeout=None) -> Result:
        return await _call(self.impl.wait, timeout, interrupt=self.impl.guest.cancel)


class Client:
    def __init__(self, process):
        self.process = process

    async def cancel(self):
        await _call(sync.Environment._terminate, self.process)

    async def wait(self, timeout=None):
        return await _call(self.process.wait, timeout,
                           interrupt=partial(sync.Environment._terminate, self.process))


class Environment:
    def __init__(self, launcher="rs-key-lab"):
        self.impl = sync.Environment(launcher)
        self.lock = asyncio.Lock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close(*exc)

    async def close(self, *exc):
        async with self.lock:
            await _call(self.impl.close, *exc)

    def key(self, name):
        return Device(self.impl.key(name))

    async def attach_key(self, name, control):
        async with self.lock:
            return Device(await _call(self.impl.attach_key, name, control))

    async def add_key(self, name, **options):
        stop = threading.Event()
        async with self.lock:
            return Device(await _call(self.impl.add_key, name, cancel=stop, interrupt=stop.set, **options))

    async def start(self, argv, **options):
        async with self.lock:
            child = None

            def launch():
                nonlocal child
                child = self.impl.start(argv, **options)

            try:
                await _call(launch)
            except asyncio.CancelledError:
                if child:
                    await Client(child).cancel()
                raise
            return Client(child)

    async def run(self, argv, *, timeout=180, **options):
        client = await self.start(argv, **options)
        try:
            return await client.wait(timeout)
        finally:
            await client.cancel()


class _Expect:
    def __init__(self, value, timeout):
        self.value = getattr(value, "impl", value)
        self.timeout = timeout

    def __getattr__(self, name):
        if not name.startswith("to_"):
            raise AttributeError(name)
        stop = threading.Event()
        checking = sync.expect(self.value, timeout=self.timeout, cancel=stop)
        interrupt = self.value.cancel if isinstance(self.value, sync.Run) else stop.set
        return partial(_call, getattr(checking, name), interrupt=interrupt)


def expect(value, *, timeout: float = 180):
    return _Expect(value, timeout)
