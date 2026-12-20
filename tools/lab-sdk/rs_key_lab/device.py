# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Compatibility imports for the device client."""

from rs_key_emu.device import (
    Capabilities, Device, Event, LabError, Prompt, ProtocolError, StaleRequest, Status,
    bounded, remaining, require_control, supports_control,
)

__all__ = ["Capabilities", "Device", "Event", "LabError", "Prompt", "ProtocolError", "StaleRequest",
           "Status", "bounded", "remaining", "require_control", "supports_control"]
