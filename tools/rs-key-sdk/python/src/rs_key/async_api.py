# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Asyncio bindings. Blocking USB and socket operations run off the event loop."""

from __future__ import annotations

import asyncio
from functools import partial
import threading

import rs_key as sync
from .device import Capabilities, Event, LabError, Prompt, ProtocolError, StaleRequest, Status
from .results import Result, RunError

__all__ = [
    "Capabilities", "Device", "Emulator", "Environment", "Event", "Lab", "LabError", "Locator",
    "Prompt", "ProtocolError", "Result", "Run", "RunError", "Session", "StaleRequest", "Status",
    "Subscription", "after", "expect",
]


async def _call(fn, *args, interrupt=None, **kwargs):
    task = asyncio.create_task(asyncio.to_thread(fn, *args, **kwargs))
    try:
        # Keep the worker alive for cleanup without shield reporting its expected
        # cancellation error to the event loop before we collect it.
        await asyncio.wait((task,))
        return task.result()
    except asyncio.CancelledError:
        if interrupt:
            await asyncio.to_thread(interrupt)
        await asyncio.gather(task, return_exceptions=True)
        raise


class Subscription:
    def __init__(self, subscribe):
        self.subscribe = subscribe
        self.impl = None

    @property
    def transition(self):
        return getattr(self.impl, "transition", None)

    @property
    def value(self) -> Event | None:
        return self.impl.value if self.impl else None

    async def __aenter__(self):
        def start():
            self.impl = self.subscribe()
        try:
            await _call(start)
        except asyncio.CancelledError:
            await self.unsubscribe()
            raise
        return self

    async def __aexit__(self, exc, value, traceback):
        if exc or not self.impl.once:
            await self.unsubscribe()
        else:
            await self.wait()

    async def wait(self, timeout=None) -> Event:
        return await _call(self.impl.wait, timeout, interrupt=self.impl.unsubscribe)

    async def unsubscribe(self):
        if self.impl:
            await _call(self.impl.unsubscribe)


class Locator:
    def __init__(self, impl):
        self.impl = impl

    async def _invoke(self, method, *args, **options):
        stop = threading.Event()
        return await _call(method, *args, cancel=stop, interrupt=stop.set, **options)

    async def wait(self, **options) -> Prompt:
        return await self._invoke(self.impl.wait, **options)

    async def enter(self, pin: str, **options):
        await self._invoke(self.impl.enter, pin, **options)

    async def choose(self, choice: str, **options):
        await self._invoke(self.impl.choose, choice, **options)

    async def approve(self, **options):
        await self._invoke(self.impl.approve, **options)

    async def hold(self, **options):
        await self._invoke(self.impl.hold, **options)

    async def deny(self, **options):
        await self._invoke(self.impl.deny, **options)

    async def touch(self, **options):
        await self._invoke(self.impl.touch, **options)


class Device:
    def __init__(self, path):
        self.impl = path if isinstance(path, sync.Device) else sync.Device(path)

    @property
    def button(self):
        return _Async(self.impl.button)

    def pin(self, purpose: str) -> Locator:
        return Locator(self.impl.pin(purpose))

    def selection(self, purpose: str) -> Locator:
        return Locator(self.impl.selection(purpose))

    def confirmation(self, purpose: str) -> Locator:
        return Locator(self.impl.confirmation(purpose))

    def presence(self) -> Locator:
        return Locator(self.impl.presence())

    def expect_prompt(self, kind: str, **options) -> Subscription:
        return Subscription(partial(self.impl.expect_prompt, kind, **options))

    def expect_event(self, event: str, **options) -> Subscription:
        return Subscription(partial(self.impl.expect_event, event, **options))

    async def on(self, event, callback) -> Subscription:
        return await Subscription(partial(self.impl.on, event, callback)).__aenter__()

    async def once(self, event, callback) -> Subscription:
        return await Subscription(partial(self.impl.once, event, callback)).__aenter__()

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        member = getattr(self.impl, name)
        if name in ("wait", "wait_for_touch", "wait_for_prompt"):
            stop = threading.Event()
            return partial(_call, member, cancel=stop, interrupt=stop.set)
        return partial(_call, member) if callable(member) else member


class _Async:
    def __init__(self, value):
        self.value = value

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return partial(_call, getattr(self.value, name))


class Emulator(_Async):
    def __init__(self, *args, **options):
        super().__init__(sync.Emulator(*args, **options))

    @classmethod
    def attach(cls, control):
        owner = cls()
        owner.value = sync.Emulator.attach(control)
        return owner

    async def __aenter__(self):
        try:
            return Device(await _call(self.value.__enter__))
        except asyncio.CancelledError:
            await _call(self.value.close)
            raise

    async def __aexit__(self, *exc):
        await _call(self.value.__exit__, *exc)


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
