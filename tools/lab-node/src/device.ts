// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { createConnection } from "node:net"
import { setTimeout as sleep } from "node:timers/promises"

export type Backend = "native" | "picoem"
export type Transport = "usbip" | "usbredir"
export type Options = { timeout?: number, signal?: AbortSignal }
type TransportAction = "disconnect" | "connect" | "power-cycle" | "host-reset" | "reset" | "cancel"
type Schedule = { action: TransportAction, delay: number }

export interface Status {
  session: string
  seq: number
  attachment: number
  backend: Backend
  transport: Transport
  process: boolean
  listening: boolean
  usb: boolean
  hid: string | null
  reader: string | null
  request: string | null
  actions: string[]
  interfaces?: string[]
}
export interface Event {
  session: string
  seq: number
  attachment: number
  event: string
  step?: number
  kind?: string
  purpose?: string
  request?: string
  hid?: string | null
  reader?: string | null
}
export interface Prompt {
  session: string
  attachment: number
  kind: string
  purpose: string
  request: string
  choices?: string[]
  actions: string[]
}

export class LabError extends Error {
  constructor(public code: string, message: string) { super(message) }
}

const limit = 65536
const defaultTimeout = 180000
const leaseCleanup = 1000
let next = 0

export function deadline(options: Options) {
  const timeout = AbortSignal.timeout(options.timeout ?? defaultTimeout)
  return options.signal ? AbortSignal.any([timeout, options.signal]) : timeout
}

export class Device {
  constructor(readonly socket: string, private readonly ownerAlive = () => true) {}

  request<T>(action: string, fields: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
    const id = ++next
    const frame = JSON.stringify({ ...fields, v: 1, id, action }) + "\n"
    if (Buffer.byteLength(frame) > limit) throw new LabError("size", "frame too large")
    signal?.throwIfAborted()
    return new Promise((resolve, reject) => {
      const conn = createConnection({ path: this.socket, signal })
      let bytes: Buffer = Buffer.alloc(0)
      function fail(error: Error) { conn.destroy(); reject(error) }
      conn.setTimeout(420000, () => fail(new LabError("timeout", "controller did not respond")))
      conn.once("connect", () => conn.write(frame))
      conn.on("error", fail)
      conn.on("close", () => reject(new LabError("lost", "controller closed the socket")))
      conn.on("data", part => {
        bytes = Buffer.concat([bytes, typeof part === "string" ? Buffer.from(part) : part])
        if (bytes.length > limit) return fail(new LabError("size", "oversized reply"))
        if (!bytes.includes(10)) return
        conn.destroy()
        if (signal?.aborted) return fail(signal.reason)
        try {
          const reply = JSON.parse(bytes.toString())
          if (reply?.v !== 1 || reply.id !== id) throw new LabError("version", "expected matching Control API v1 reply")
          if ("error" in reply) {
            if ("result" in reply || typeof reply.error?.code !== "string" || typeof reply.error.message !== "string")
              throw new LabError("frame", "invalid error reply")
            throw new LabError(reply.error.code, reply.error.message)
          }
          if (!("result" in reply)) throw new LabError("frame", "missing result")
          resolve(reply.result)
        } catch (error) {
          reject(error instanceof LabError ? error : new LabError("frame", "invalid JSON"))
        }
      })
    })
  }

  async step(signal?: AbortSignal) {
    return (await this.request<{step:number}>("step", {}, signal)).step
  }

  async status(signal?: AbortSignal) {
    if (!this.ownerAlive()) throw new LabError("ended", "owner exited")
    const row = await this.request<Status>("status", {}, signal)
    signal?.throwIfAborted()
    if (!row?.session || !Array.isArray(row.actions)) throw new LabError("role", "expected a device socket")
    return row
  }

  prompt(signal?: AbortSignal) { return this.request<Prompt | null>("prompt", {}, signal) }
  pin(purpose: string) { return new Locator(this, "pin", purpose) }
  confirmation(purpose: string) { return new Locator(this, "confirmation", purpose) }
  selection(purpose: string) { return new Locator(this, "selection", purpose) }
  presence() { return new Locator(this, "presence", "button") }
  disconnect(signal?: AbortSignal) { return this.request<Status>("disconnect", {}, signal) }
  connect(signal?: AbortSignal) { return this.request<Status>("connect", {}, signal) }
  powerCycle(signal?: AbortSignal) { return this.request<Status>("power-cycle", {}, signal) }

  async ready(options: Options = {}) {
    const signal = deadline(options)
    while (true) {
      try {
        const row = await this.status(signal)
        if (row.hid) return row
        if (row.interfaces && !row.interfaces.includes("hid"))
          throw new LabError("unsupported", "owner cannot observe HID")
      } catch (e) {
        if (!["ENOENT", "ECONNREFUSED"].includes((e as NodeJS.ErrnoException).code ?? "")) throw e
      }
      await sleep(50, undefined, { signal })
    }
  }

  async *events(from: Status, options: Options = {}): AsyncGenerator<Event> {
    const signal = deadline(options)
    let after = from.seq
    const session = from.session
    try {
      while (true) {
        if (from.actions.includes("frame")) await this.prompt(signal)
        const rows = await this.request<Event[]>("events", { session, after, timeout: 0.1 }, signal)
        for (const row of rows) {
          if (row.seq !== ++after) throw new LabError("gap", "non-contiguous journal")
          yield { ...row, session }
        }
      }
    } catch (e) {
      if (e instanceof LabError && e.code === "gap") await this.status(signal)
      throw e
    }
  }

  async expectEvent(name: string, action: (signal: AbortSignal) => unknown, options: Options & {kind?: string, purpose?: string} = {}, schedule?: Schedule) {
    const stop = new AbortController()
    const timeout = options.timeout ?? defaultTimeout
    const end = performance.now() + timeout
    const expired = new DOMException("event and action exceeded deadline", "TimeoutError")
    const timer = setTimeout(() => stop.abort(expired), timeout)
    const signal = options.signal ? AbortSignal.any([stop.signal, options.signal]) : stop.signal
    const waiting = async (start: Status) => {
      for await (const row of this.events(start, {signal, timeout})) {
        if (row.event === name && (!options.kind || row.kind === options.kind)
            && (!options.purpose || row.purpose === options.purpose)) {
          if (schedule) {
            if (schedule.delay) await sleep(schedule.delay, undefined, {signal})
            const now = await this.status(signal)
            const {session, attachment} = row
            if (now.session !== session || now.attachment !== attachment)
              throw new LabError("stale", "scheduled action belongs to a previous attachment")
            if (performance.now() >= end) throw expired
            await this.request(schedule.action, {session, attachment}, signal)
          }
          return row
        }
      }
      throw new LabError("lost", "event stream ended")
    }
    try {
      signal.throwIfAborted()
      if (name === "prompt") await this.prompt(signal)
      const start = await this.status(signal)
      signal.throwIfAborted()
      if (performance.now() >= end) throw expired
      if (schedule && (!Number.isFinite(schedule.delay) || schedule.delay < 0 ||
          !["disconnect","connect","power-cycle","host-reset","reset","cancel"].includes(schedule.action)))
        throw new LabError("invalid", "invalid transport action or delay")
      if (schedule && !start.actions.includes(schedule.action))
        throw new LabError("unsupported", "owner cannot perform this action")
      const aborted = new Promise<never>((_, reject) =>
        signal.addEventListener("abort", () => reject(signal.reason), {once:true}))
      const [event] = await Promise.race([
        aborted, Promise.all([waiting(start), Promise.resolve().then(() => action(signal))])
      ])
      signal.throwIfAborted()
      if (performance.now() >= end) throw expired
      return event
    } finally {
      clearTimeout(timer)
      stop.abort()
    }
  }
}

export function after(key: Device, event: string, action: TransportAction,
                      trigger: (signal: AbortSignal) => unknown, options: Options & {delay?: number} = {}) {
  return key.expectEvent(event, trigger, options, {action, delay: options.delay ?? 0})
}

export class Locator {
  constructor(private key: Device, readonly kind: string, readonly purpose: string) {}

  async wait(options: Options = {}) {
    const signal = deadline(options)
    const start = await this.key.status(signal)
    if (!start.actions.includes("prompt") || (this.kind !== "presence" && !start.actions.includes("frame")))
      throw new LabError("unsupported", "prompt unavailable")
    while (true) {
      const prompt = await this.key.prompt(signal)
      const now = await this.key.status(signal)
      if (start.session !== now.session || start.attachment !== now.attachment || !now.usb)
        throw new LabError("stale", "attachment changed")
      if (prompt?.kind === this.kind && prompt.purpose === this.purpose) return prompt
      await sleep(75, undefined, { signal })
    }
  }

  private async act(action: string, fields: Record<string, string>, options: Options) {
    const signal = deadline(options)
    const target = await this.wait({ signal })
    if (!target.actions.includes(action) || fields.choice && !target.choices?.includes(fields.choice))
      throw new LabError("unsupported", "action unavailable")
    let lease: string
    while (true) {
      const now = await this.key.prompt(signal)
      if (now?.request !== target.request || now.session !== target.session || now.attachment !== target.attachment)
        throw new LabError("stale", "prompt changed")
      try {
        lease = (await this.key.request<{lease:string}>("claim", {}, signal)).lease
        break
      } catch (e) {
        if (!(e instanceof LabError && e.code === "busy")) throw e
        await sleep(75, undefined, {signal})
      }
    }
    try {
      await this.key.request(action, { ...fields, lease, request: target.request }, signal)
    } finally {
      try { await this.key.request("yield", {lease}, AbortSignal.timeout(leaseCleanup)) }
      catch (e) {
        if (!(e instanceof LabError && ["busy", "stale"].includes(e.code))) throw e
      }
    }
    signal.throwIfAborted()
  }
  enter(pin: string, options: Options = {}) { return this.act("enter-pin", {pin}, options) }
  choose(choice: string, options: Options = {}) { return this.act("select", {choice}, options) }
  async hold(options: Options = {}) {
    if (this.kind !== "confirmation" || this.purpose !== "hold")
      throw new LabError("unsupported", "expected a hold confirmation")
    await this.approve(options)
  }
  approve(options: Options = {}) { return this.act("approve", {}, options) }
  deny(options: Options = {}) { return this.act("deny", {}, options) }
  touch(options: Options = {}) { return this.act("touch", {}, options) }
}
