# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

from dataclasses import dataclass

from .environment import Environment
from .session import Session


@dataclass(frozen=True)
class Lab:
    launcher: str = "rs-key-lab"

    def environment(self) -> Environment:
        return Environment(self.launcher)

    def session(self, **options) -> Session:
        return Session(launcher=self.launcher, **options)
