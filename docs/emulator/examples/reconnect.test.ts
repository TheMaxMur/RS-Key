// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import assert from "node:assert/strict"
import { test } from "node:test"
import { Emulator } from "@rs-key/sdk"

for (const backend of ["native", "picoem"] as const) {
  test(backend + " reopens FIDO on the same key", async () => {
    const owner = await Emulator.start({ backend })
    try {
      const key = owner.device
      const first = await key.ready({ timeout: 30_000 })
      assert.ok(first.hid)

      await key.disconnect()
      const unplugged = await key.status()
      assert.equal(unplugged.usb, false)
      assert.equal(unplugged.hid, null)

      await key.connect()
      const next = await key.ready({ timeout: 30_000 })
      assert.equal(next.session, first.session)
      assert.ok(next.attachment > first.attachment)
      assert.ok(next.hid)
    } finally {
      await owner.close()
    }
  })
}
