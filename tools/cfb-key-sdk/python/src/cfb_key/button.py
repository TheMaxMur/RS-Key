# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Leased edges and owner-timed gestures on one specific attachment."""

from .device import DeviceError


class Button:
    def __init__(self, key):
        self.key = key
        self._lease = None
        self._target = None

    def _address(self):
        row = self.key.status()
        if "button" not in row.capabilities.actions:
            raise DeviceError("unsupported", "start a button board with free_button=True")
        return dict(session=row.session, attachment=row.attachment)

    def pressed(self) -> bool:
        row = self.key.status()
        if row.button is None:
            raise DeviceError("unsupported", "no button state")
        return row.button

    def down(self):
        if self._lease:
            self.key.request("claim", lease=self._lease, **self._target)
            return
        self._target = self._address()
        self._lease = self.key.request("claim", **self._target)["lease"]
        try:
            self.key.request("button", gesture="down", lease=self._lease, **self._target)
        except BaseException:
            self.close()
            raise

    def up(self):
        if not self._lease:
            raise DeviceError("stale", "this client has no held button")
        try:
            self.key.request("button", gesture="up", lease=self._lease, **self._target)
        finally:
            self.close()

    def close(self):
        lease, self._lease = self._lease, None
        if lease:
            try:
                self.key.request("yield", lease=lease, **self._target)
            except DeviceError as error:
                if error.code not in ("stale", "busy"):
                    raise

    def click(self, count: int = 1, duration: int = 120, interval: int = 160):
        self.key.request("button", gesture="click", count=count, duration=duration,
                         interval=interval, **self._address())

    def hold(self, duration: int):
        self.key.request("button", gesture="hold", duration=duration, **self._address())
