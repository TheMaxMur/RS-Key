# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Control a cfb-Key emulator from an existing application or test suite."""

from .device import Capabilities, Device, Event, DeviceError, Prompt, ProtocolError, StaleRequest, Status
from .emulator import Emulator
from .library import Library, SavedDevice, Snapshot
from .schedule import after
from .waits import Locator, Subscription, expect

__all__ = [
    "Library", "SavedDevice", "Snapshot",
    "Capabilities", "Device", "Emulator", "Event", "DeviceError", "Locator", "Prompt", "ProtocolError",
    "StaleRequest", "Status", "Subscription", "after", "expect",
]
