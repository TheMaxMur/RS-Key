# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Old guest runner kept for repository compatibility tests only."""

from rs_key import Device, DeviceError, ProtocolError, StaleRequest, after
from rs_key.waits import Expect
from .environment import Environment
from .lab import Lab
from .session import Session
from .results import Result, Run, RunError


class LegacyExpect(Expect):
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


def expect(value, *, timeout=180, cancel=None):
    return LegacyExpect(value, timeout, cancel)
