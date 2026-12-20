# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Session assertions extend the standalone key expectations."""

from __future__ import annotations

import threading

from rs_key_emu.waits import Expect as KeyExpect, Locator, Subscription
from .session import Result, Run

__all__ = ["Locator", "Subscription", "Expect", "expect"]


class Expect(KeyExpect):
    def to_succeed(self) -> list[Result]:
        if not isinstance(self.value, Run):
            raise TypeError("expected a Run")
        rows = self.value.wait(self.timeout)
        for row in rows:
            if row.kind != "client" or row.code:
                raise AssertionError(f"expected success, {row.backend}/{row.transport} "
                                     f"round {row.round} ended {row.kind} {row.code}")
        return rows

    def to_have_exit_code(self, code: int) -> None:
        if not isinstance(self.value, Result):
            raise TypeError("expected a Result")
        if self.value.kind != "client" or self.value.code != code:
            raise AssertionError(f"expected client {code}, got {self.value.kind} {self.value.code}")


def expect(value, *, timeout: float = 180, cancel: threading.Event | None = None) -> Expect:
    return Expect(value, timeout, cancel)
