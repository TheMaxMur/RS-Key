# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Schedule device actions against a specific attachment."""

from dataclasses import dataclass
import time

from .device import Device, DeviceError, bounded, remaining
from .waits import Subscription


@dataclass(frozen=True)
class Transition:
    action: str
    event: str
    attachment: int
    elapsed: float
    clock: str = "host-monotonic"


def after(key: Device, event: str, action: str, *, delay: float = 0, timeout: float = 180):
    """Schedule one transport action against a specific attachment."""
    if delay < 0 or action not in {"disconnect", "connect", "power-cycle", "host-reset", "reset", "cancel"}:
        raise ValueError("expected an available transport action and nonnegative delay")
    end = time.monotonic() + timeout
    if action not in bounded(end, None, key.capabilities).actions:
        raise DeviceError("unsupported", "owner cannot perform this action")
    return Scheduled(key, event, action, delay, remaining(end, None))


class Scheduled(Subscription):
    def __init__(self, key, event, action, delay, timeout):
        self.action, self.delay = action, delay
        self.transition: Transition | None = None
        super().__init__(key, event, self.perform, once=True, timeout=timeout)

    def perform(self, row):
        start = time.monotonic()
        if self.stop.wait(min(self.delay, remaining(self.end, self.stop))):
            raise DeviceError("cancelled", "scheduled action cancelled")
        status = bounded(self.end, self.stop, self.key.status)
        if (row.session, row.attachment) != (status.session, status.attachment):
            raise DeviceError("stale", "scheduled action belongs to a previous attachment")
        bounded(self.end, self.stop, self.key.request, self.action, session=row.session, attachment=row.attachment)
        self.transition = Transition(self.action, row.event, row.attachment, time.monotonic() - start)
