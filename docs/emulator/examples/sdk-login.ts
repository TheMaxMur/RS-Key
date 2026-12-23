// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { execFile } from "node:child_process"
import { fileURLToPath } from "node:url"
import { promisify } from "node:util"
import { Emulator, type Device } from "@rs-key/sdk"

const run = promisify(execFile)
const client = fileURLToPath(new URL("./check_key.py", import.meta.url))

async function answer(key: Device, signal: AbortSignal) {
  await key.presence().touch({ signal, timeout: 30_000 }) // Registration
  await key.presence().touch({ signal, timeout: 30_000 }) // Sign-in
}

const backend = process.argv[2]
if (backend !== "native" && backend !== "picoem") {
  throw new Error("Choose native or picoem")
}

const owner = await Emulator.start({ backend, record: "runs" })
try {
  const key = owner.device
  const status = await key.ready({ timeout: 30_000 })
  if (!status.hid) throw new Error("Missing FIDO HID interface")
  console.log(backend, "attachment", status.attachment)
  await key.step()

  const stop = new AbortController()
  const app = run(process.env.PYTHON ?? "python", [client, status.hid], { timeout: 90_000 })
  const buttons = answer(key, stop.signal)
  try {
    const [{ stdout }] = await Promise.all([app, buttons])
    process.stdout.write(stdout)
  } finally {
    stop.abort()
    if (app.child.exitCode === null && app.child.signalCode === null) app.child.kill()
    await Promise.allSettled([app, buttons])
  }
} finally {
  await owner.close()
}
console.log("Recording:", owner.recording)
