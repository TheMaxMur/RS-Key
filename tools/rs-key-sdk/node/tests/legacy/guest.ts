// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { access, rename, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { deadline, DeviceError, type Backend, type Options, type Transport } from "../../dist/device.js"
import { readResult, type Run } from "./results.js"

export class Guest {
  private state: "open" | "pending" | "closed" = "open"
  private number = 1

  constructor(private run: Run, private path: string, private backend: Backend, private transport: Transport) {}

  private async waitFor(path: string, signal?: AbortSignal) {
    for (;;) {
      signal?.throwIfAborted()
      if (this.run.ended) {
        await this.run.toSucceed()
        throw new DeviceError("lost", "guest exited before replying")
      }
      try { await access(path); return }
      catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e }
      await sleep(50, undefined, {signal})
    }
  }

  async ready(options: Options) {
    try { await this.waitFor(join(this.path, "ready"), deadline(options)) }
    catch (e) { await this.cancel(); throw e }
  }

  private async submit(argv: string[] | null) {
    const data = JSON.stringify(argv)
    if (Buffer.byteLength(data) > 65536) throw new DeviceError("size","guest argument list exceeds 64 KiB")
    const tmp = join(this.path, "request.tmp")
    await writeFile(tmp, data, {flag:"wx",mode:0o600})
    await rename(tmp, join(this.path, "request-" + this.number))
  }

  async exec(argv: string[], options: Options = {}) {
    if (this.state !== "open") throw new DeviceError("state","guest closed or command pending")
    if (!Array.isArray(argv) || !argv.length || argv.some(a => typeof a !== "string" || a.includes("\0")))
      throw new DeviceError("invalid","expected a guest argument list")
    const signal = deadline(options)
    this.state = "pending"
    try {
      signal.throwIfAborted()
      await this.submit(argv)
      const path = join(this.path, String(this.number))
      await this.waitFor(join(path, "result.json"), signal)
      const result = await readResult(path, this.backend, this.transport, this.number)
      signal.throwIfAborted()
      ++this.number
      this.state = "open"
      return result
    } catch (e) { await this.cancel(); throw e }
  }

  async cancel() {
    this.state = "closed"
    await this.run.cancel()
  }

  async close(options: Options = {}) {
    if (this.state === "closed") return
    if (this.state === "pending") {
      await this.cancel()
      throw new DeviceError("busy","guest command pending")
    }
    this.state = "closed"
    try {
      await this.submit(null)
      await this.run.toSucceed(options)
    } catch (e) { await this.cancel(); throw e }
  }
}
