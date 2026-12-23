// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import assert from "node:assert/strict"
import { DeviceError, Emulator, type Device } from "@rs-key/sdk"

async function handoff(key: Device, other: Device) {
  const first = await key.selection("onboarding").wait({ timeout: 30_000 })
  await key.control(async () => {
    await assert.rejects(other.control(async () => {}),
      e => e instanceof DeviceError && e.code === "busy")
    console.log("Second client: busy")
  })

  const select = (client: Device, choice: string, signal: AbortSignal) =>
    client.control(k => k.request("select", { request: first.request, choice }, signal), signal)

  await key.expectEvent("prompt-closed", signal => select(other, "skip", signal),
    { timeout: 15_000 })
  console.log("Second client: skipped onboarding")

  // The first client still has a decision for a screen that has closed.
  await assert.rejects(select(key, "set", AbortSignal.timeout(5_000)),
    e => e instanceof DeviceError && e.code === "stale")
  console.log("Old request: stale")

  await key.control(k => k.step())
  console.log("First client: control restored")
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")
const owner = await Emulator.start({ backend, board: "display", exportOnly: true })
try {
  const other = await Emulator.attach(owner.device.socket)
  try {
    await handoff(owner.device, other.device)
  } finally {
    await other.close()
  }
} finally {
  await owner.close()
}
