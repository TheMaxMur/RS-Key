# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Asyncio bindings. Blocking USB and socket operations run off the event loop."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from functools import partial
import threading

import cfb_key as sync
from .device import Capabilities, Event, DeviceError, Prompt, ProtocolError, StaleRequest, Status

__all__ = [
    "Capabilities", "Device", "Emulator", "Library", "SavedDevice", "Snapshot", "Event", "DeviceError", "Locator",
    "Prompt", "ProtocolError", "StaleRequest", "Status",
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

    @asynccontextmanager
    async def control(self):
        scope = self.impl.control()
        try:
            await _call(scope.__enter__)
        except asyncio.CancelledError as exc:
            await _call(scope.__exit__, type(exc), exc, exc.__traceback__)
            raise
        try:
            yield self
        except BaseException as exc:
            await _call(scope.__exit__, type(exc), exc, exc.__traceback__)
            raise
        else:
            await _call(scope.__exit__, None, None, None)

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
        if name in ("wait", "wait_for_touch", "wait_for_prompt", "pause"):
            stop = threading.Event()
            return partial(_call, member, cancel=stop, interrupt=stop.set)
        return partial(_call, member) if callable(member) else member


class _Async:
    def __init__(self, value):
        self.value = value

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        member = getattr(self.value, name)
        return partial(_call, member) if callable(member) else member


class _Reference(_Async):
    def __getattr__(self, name):
        member = super().__getattr__(name)
        if not callable(member):
            return member
        async def call(*args, **kwargs):
            result = await member(*args, **kwargs)
            if isinstance(result, sync.Snapshot):
                return Snapshot(result)
            if isinstance(result, sync.SavedDevice):
                return SavedDevice(result)
            return result
        return call


class SavedDevice(_Reference):
    def start(self, **options):
        return Emulator._wrap(self.value.start(**options))


class Snapshot(_Reference):
    def fork(self, **options):
        return Emulator._wrap(self.value.fork(**options))


class Library(_Reference):
    def start(self, **options):
        return Emulator._wrap(self.value.start(**options))

    def __init__(self, **options):
        super().__init__(sync.Library(**options))

    @classmethod
    def temporary(cls, **options):
        result = cls(**options)
        result.value = sync.Library._allocate(**options)
        return result

    async def __aenter__(self):
        await _call(self.value._initialize)
        return self

    async def __aexit__(self, *exc):
        await self.close()


class Emulator(_Async):
    def __init__(self, *args, **options):
        super().__init__(sync.Emulator(*args, **options))

    @classmethod
    def _wrap(cls, value):
        owner = cls.__new__(cls)
        owner.value = value
        return owner

    @classmethod
    def attach(cls, control=None, **options):
        return cls._wrap(sync.Emulator.attach(control, **options))

    async def __aenter__(self):
        try:
            return Device(await _call(self.value.__enter__))
        except asyncio.CancelledError:
            await _call(self.value.close)
            raise

    async def __aexit__(self, *exc):
        await _call(self.value.__exit__, *exc)


def after(key: Device, event: str, action: str, **options) -> Subscription:
    return Subscription(partial(sync.after, key.impl, event, action, **options))


class _Expect:
    def __init__(self, value, timeout):
        self.value = getattr(value, "impl", value)
        self.timeout = timeout

    def __getattr__(self, name):
        if not name.startswith("to_"):
            raise AttributeError(name)
        stop = threading.Event()
        checking = sync.expect(self.value, timeout=self.timeout, cancel=stop)
        interrupt = stop.set
        return partial(_call, getattr(checking, name), interrupt=interrupt)


def expect(value, *, timeout: float = 180):
    return _Expect(value, timeout)
