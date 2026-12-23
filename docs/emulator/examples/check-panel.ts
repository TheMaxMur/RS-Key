// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import assert from "node:assert/strict"
import { existsSync } from "node:fs"
import { Emulator } from "@rs-key/sdk"

const [backend, path, mode] = process.argv.slice(2)
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")
if (!path || (mode !== undefined && mode !== "--capture")) {
  throw new Error("Expected baseline.ppm [--capture]")
}
const update = mode === "--capture"
if (update && existsSync(path)) throw new Error("Choose a new baseline file")

const owner = await Emulator.start({ backend, board: "display", exportOnly: true })
try {
  const key = owner.device
  const target = key.selection("onboarding")
  const prompt = await target.wait({ timeout: 30_000 })
  assert.ok(prompt.choices?.includes("skip") && prompt.actions.includes("select"))
  assert.equal((await key.frame(true)).length, 240 * 320 * 2)
  await key.compareScreen(path, { update, diff: path + ".diff.ppm" })
  await key.expectEvent("prompt-closed",
    signal => target.choose("skip", { signal }), { timeout: 15_000 })
  console.log(update ? "Captured" : "Matched", path)
} finally {
  await owner.close()
}
