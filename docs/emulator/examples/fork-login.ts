// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Library, type Device, type Status } from "@rs-key/sdk"

const run = promisify(execFile)
const client = fileURLToPath(new URL("./fido_counter.py", import.meta.url))
const profile = fileURLToPath(new URL("./usb.toml", import.meta.url))

async function answer(key: Device, before: Status, signal: AbortSignal) {
  for await (const event of key.events(before, { signal })) {
    if (event.attachment !== before.attachment) throw new Error("USB changed")
    if (event.event !== "prompt") continue
    const { kind, purpose, request } = event
    if (kind !== "presence" || purpose !== "button" || !request) {
      throw new Error("Expected a button prompt")
    }
    await key.control(k => k.request("touch", { request }, signal), signal)
    return
  }
  throw new Error("No button prompt")
}

async function runClient(key: Device, registration: string, ...args: string[]) {
  const before = await key.ready({ timeout: 30_000 })
  assert.ok(before.hid)
  const stop = new AbortController()
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(30_000)])
  const app = run(process.env.PYTHON ?? "python",
    [client, before.hid, registration, ...args], { signal })
  const touch = answer(key, before, signal)
  try {
    const [{ stdout }] = await Promise.all([app, touch])
    process.stdout.write(stdout)
  } finally {
    stop.abort()
    await Promise.allSettled([app, touch])
  }
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") throw new Error("Choose native or picoem")

const folder = await mkdtemp(join(tmpdir(), "rp-"))
try {
  const registration = join(folder, "alice.bin")
  const library = await Library.temporary()
  try {
    const saved = await library.create("alice", { backend, profile })
    const owner = await saved.start()
    try {
      await runClient(owner.device, registration, "--register")
    } finally {
      await owner.close()
    }

    const snapshot = await saved.snapshot("enrolled")
    for (const [label, counters] of [["A", [1, 2]], ["B", [1]]] as const) {
      const fork = await snapshot.fork()
      try {
        assert.equal((await fork.device.status()).backend, backend)
        console.log("Fork", label)
        for (const count of counters) {
          await runClient(fork.device, registration, "--expect", String(count))
        }
      } finally {
        await fork.close()
      }
    }
  } finally {
    await library.close()
  }
} finally {
  await rm(folder, { recursive: true, force: true })
}
