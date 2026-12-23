// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Emulator, deadline, type Device, type Status } from "@rs-key/sdk"

const expected = ["GetInfo", "MakeCredential", "GetAssertion"]

async function exchanges(key: Device, start: Status, cursor: number, end: number) {
  const pending = new Map<number, string>()
  const seen: string[] = []
  const signal = deadline({ timeout: 5_000 })
  while (cursor < end) {
    const page = await key.request<unknown>("events",
      { session: start.session, after: cursor }, signal)
    assert.ok(Array.isArray(page) && page.length, "Missing end marker")
    for (const row of page) {
      assert.equal(row.session, start.session)
      assert.equal(row.attachment, start.attachment)
      assert.equal(row.seq, ++cursor, "Missing event")
      if (cursor === end) {
        assert.equal(row.event, "step")
        assert.equal(pending.size, 0, "Incomplete exchange")
        return seen
      }

      if (row.event === "usb-request" && expected.includes(row.operation)) {
        pending.set(cursor, row.operation)
      }
      if (row.event === "usb-response" && pending.has(row.request_seq)) {
        assert.equal(row.operation, pending.get(row.request_seq))
        assert.equal(row.status_code, "00")
        pending.delete(row.request_seq)
        console.log(row.operation, row.request_seq, "->", cursor, "OK")
        seen.push(row.operation)
      }
    }
  }
  throw new Error("Expected two distinct markers")
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")
const client = fileURLToPath(new URL("./check_key.py", import.meta.url))
const owner = await Emulator.start({ backend, auto: true })
try {
  const key = owner.device
  const start = await key.ready({ timeout: 30_000 })
  assert.ok(start.hid, "Missing FIDO path")
  const begin = await key.step()
  const { stdout } = await promisify(execFile)(process.env.PYTHON ?? "python",
    [client, start.hid], { timeout: 90_000 })
  process.stdout.write(stdout)
  assert.deepEqual(await exchanges(key, start, begin, await key.step()), expected)
} finally {
  await owner.close()
}
