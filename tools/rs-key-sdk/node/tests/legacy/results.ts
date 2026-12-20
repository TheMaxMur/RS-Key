// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { readFile } from "node:fs/promises"
import { join } from "node:path"
import { DeviceError, type Backend, type Options, type Transport } from "../../dist/device.js"
import type { Owner } from "./owner.js"

export interface Result {
  backend: Backend
  transport: Transport
  kind: string
  code: number
  round: number
  seconds: number
  stdout: Buffer
  stderr: Buffer
}

export class RunError extends DeviceError {
  constructor(code: string, message: string, public results: Result[]) { super(code, message) }
}

function metadata(row: Record<string, unknown>) {
  return typeof row?.kind === "string" && typeof row.message === "string"
    && typeof row.seconds === "number" && Number.isFinite(row.seconds) && row.seconds >= 0
}

export async function readResult(path: string, backend: Backend, transport: Transport, round: number): Promise<Result> {
  const data = JSON.parse(await readFile(join(path, "result.json"), "utf8"))
  if (!metadata(data) || data.stdout !== "stdout" || data.stderr !== "stderr" || data.backend !== backend ||
      data.transport !== transport || data.round !== round || !Number.isInteger(data.code))
    throw new DeviceError("launcher", "invalid round")
  return {...data, stdout: await readFile(join(path, "stdout")), stderr: await readFile(join(path, "stderr"))}
}

export class Run {
  constructor(private owner: Owner, readonly directory: string, private backend: Backend,
              private transport: Transport, private repeat: number) {}
  get ended() { return this.owner.ended }
  cancel() { return this.owner.cancel() }

  async wait(options: Options = {}): Promise<Result[]> {
    const signals = options.signal ? [options.signal] : []
    if (options.timeout !== undefined) signals.push(AbortSignal.timeout(options.timeout))
    const stop = AbortSignal.any(signals)
    const interrupt = () => { void this.owner.cancel().catch(() => {}) }
    if (stop.aborted) interrupt()
    stop.addEventListener("abort", interrupt)
    let exit
    try { exit = await this.owner.done }
    finally { stop.removeEventListener("abort", interrupt) }
    stop.throwIfAborted()
    const root = join(this.directory, "results", this.backend)
    const results: Result[] = []
    try {
      for (let i = 1; i <= this.repeat; ++i) {
        const path = join(root, String(i))
        results.push(await readResult(path, this.backend, this.transport, i))
      }
      const summary = JSON.parse(await readFile(join(root, "session.json"), "utf8"))
      stop.throwIfAborted()
      if (!metadata(summary) || !Number.isInteger(summary.status))
        throw new RunError("launcher", "invalid session", results)
      if (summary.kind !== "client") throw new RunError(summary.kind, "session failed", results)
      const code = results.find(r => r.code)?.code ?? 0
      if (exit !== summary.status || exit !== (code < 0 ? 128 - code : code))
        throw new RunError("launcher", "inconsistent session outcome", results)
      return results
    } catch (e) {
      stop.throwIfAborted()
      if (e instanceof RunError) throw e
      throw new RunError("launcher", "missing or incomplete reports", results)
    }
  }

  async toSucceed(options?: Options) {
    const results = await this.wait(options)
    const bad = results.find(r => r.kind !== "client" || r.code !== 0)
    if (bad) throw new RunError(bad.kind, `round ${bad.round} failed (${bad.code})`, results)
    return results
  }
}
