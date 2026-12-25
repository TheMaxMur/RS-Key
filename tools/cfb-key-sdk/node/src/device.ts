// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

import { randomBytes } from "node:crypto"
import { readFile,writeFile } from "node:fs/promises"
import { readFileSync } from "node:fs"
import { resolve } from "node:path"
import { createConnection } from "node:net"
import { setTimeout as sleep } from "node:timers/promises"

const clientPauseBit = 2 ** 52
const inputs = new Set(["touch","deny","approve","select","enter-pin","button","wake","press","release"])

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
  button?: boolean | null
  keyboard?: boolean
  otp_hid?: string | null
  build?: Record<string, unknown>
  name?: string
  ready?: boolean
  record?: string | null
  export_port?: number | null
  controller?: string | null
  control?: string
  paused?: boolean
  pause_id?: number | null
  control_epoch?: number
  fault?: boolean
  interrupted?: boolean
  touch_pending?: boolean
  device_id?: string | null
  panel?: boolean
}
export interface Event {
  session: string
  seq: number
  attachment: number
  event: string
  step?: number
  down?: boolean
  attempt?: number
  controller?: string | null
  control_epoch?: number
  fault?: boolean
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

export class DeviceError extends Error {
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
  readonly button = new Button(this)
  constructor(readonly socket: string, private readonly ownerAlive = () => true) {}

  private lease?: string
  private session?: string
  private recording?: string
  bind(session: string, recording?: string) {
    this.session = session
    this.recording = recording
  }
  async control<T>(fn: (key: Device) => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (this.lease) throw new DeviceError("busy","already controlling input")
    const {lease} = await this.request<{lease:string}>("claim",{},signal)
    this.lease = lease
    let failure: unknown
    let completed = false
    const renewal = setInterval(() => {
      this.request("claim",{lease},AbortSignal.timeout(3000)).catch(e => { failure = e })
    },5000)
    try {
      const result = await fn(this)
      if (failure) throw failure
      signal?.throwIfAborted()
      completed = true
      return result
    } finally {
      clearInterval(renewal)
      this.lease = undefined
      try { await this.request("yield",{lease},AbortSignal.timeout(3000)) }
      catch (e) { if (completed) throw e }
    }
  }
  async takeControl(signal?: AbortSignal) {
    const {session,attachment,control_epoch} = await this.status(signal)
    return this.request<Status>("take-control",{session,attachment,control_epoch},signal)
  }
  resume(signal?: AbortSignal) { return this.request<Status>("resume",{},signal) }
  async pause(options: Options = {}) {
    if (process.env.CI) throw new DeviceError("unsupported","inspection disabled in CI")
    const signal=deadline(options)
    const start=await this.status(signal)
    // Cancellation can arrive after the owner paused but before acknowledgement.
    let pause_id = clientPauseBit + randomBytes(6).readUIntBE(0,6)
    try {
      const paused = await this.request<Status>("pause",{
        session:start.session, attachment:start.attachment, request:start.request, pause_id
      },signal)
      pause_id = paused.pause_id ?? pause_id
      for (;;) {
        const current=await this.status(signal)
        if (current.session!==start.session || current.attachment!==start.attachment || current.request!==start.request)
          throw new DeviceError("stale","key or request changed during inspection")
        if (!current.paused) return
        if (current.pause_id !== pause_id) throw new DeviceError("stale", "breakpoint changed")
        await sleep(50,undefined,{signal})
      }
    } catch (e) {
      await this.request("resume", {session:start.session,attachment:start.attachment,pause_id}, AbortSignal.timeout(1000)).catch(()=>{})
      throw e
    }
  }
  async frame(safe=false,signal?:AbortSignal) {
    const pixels=Buffer.alloc(240*320*2)
    let offset=0
    let frame:string|undefined
    while(offset<pixels.length){
      const part=await this.request<{data:string,offset:number,frame:string,size:number,safe:boolean}>("frame",{offset,frame,safe},signal)
      if(safe&&part.safe!==true)throw new DeviceError("unsupported","owner cannot classify frames")
      const chunk=Buffer.from(part.data,"base64")
      frame??=part.frame
      if(!frame||part.frame!==frame||part.size!==pixels.length||part.offset!==offset||!chunk.length||offset+chunk.length>pixels.length)
        throw new DeviceError("frame","inconsistent panel frame")
      offset+=chunk.copy(pixels,offset)
    }
    return pixels
  }
  async compareScreen(path:string,options:{update?:boolean,diff?:string,masks?:number[][],signal?:AbortSignal}={}){
    const raw=await this.frame(true,options.signal)
    const head=Buffer.from("P6\n240 320\n255\n")
    const image=Buffer.alloc(240*320*3)
    for(let i=0;i<240*320;i++){
      const p=raw.readUInt16BE(2*i)
      image[3*i]=(p>>11)*255/31
      image[3*i+1]=((p>>5)&63)*255/63
      image[3*i+2]=(p&31)*255/31
    }
    for(const mask of options.masks??[]){
      const [x,y,w,h]=mask
      if(mask.length!==4||!mask.every(Number.isInteger)||x<0||y<0||w<=0||h<=0||x+w>240||y+h>320)throw new RangeError("mask outside screen")
      for(let j=y;j<y+h;j++)image.fill(0,3*(240*j+x),3*(240*j+x+w))
    }
    if(options.update)return writeFile(path,Buffer.concat([head,image]))
    const expected=await readFile(path)
    if(expected.length!==head.length+image.length||!expected.subarray(0,head.length).equals(head)) throw new DeviceError("frame","invalid screen baseline")
    if(!expected.subarray(head.length).equals(image)){
      if(options.diff){
        for(let i=0;i<image.length;i++)image[i]=Math.abs(image[i]-expected[head.length+i])
        await writeFile(options.diff,Buffer.concat([head,image]),{flag:"wx"})
      }
      throw new DeviceError("mismatch","onboarding screen differs from the baseline")
    }
  }

  request<T>(action: string, fields: Record<string, unknown> = {}, signal?: AbortSignal): Promise<T> {
    if(this.session&&action!=="status")fields={session:this.session,...fields}
    if(action==="claim")fields={client:"node",...fields}
    if(this.lease){
      if(action==="yield")return Promise.resolve(undefined as T)
      fields={lease:this.lease,...fields}
    }
    const id = ++next
    const frame = JSON.stringify({ ...fields, v: 1, id, action }) + "\n"
    if (Buffer.byteLength(frame) > limit) throw new DeviceError("size", "frame too large")
    signal?.throwIfAborted()
    let unconfirmed = false
    return new Promise<T>((resolve, reject) => {
      let path = this.socket
      if (process.platform === "win32") {
        path = readFileSync(path, "ascii")
        if (!/^\\\\\.\\pipe\\cfbk-emu-[a-f0-9]{32}$/.test(path))
          throw new DeviceError("role", "invalid private pipe")
      }
      const conn = createConnection({ path, signal })
      let bytes: Buffer = Buffer.alloc(0)
      function fail(error: Error) { conn.destroy(); reject(error) }
      conn.setTimeout(420000, () => fail(new DeviceError("timeout", "controller did not respond")))
      conn.once("connect", () => {
        unconfirmed = inputs.has(action)
        conn.write(frame)
      })
      conn.on("error", fail)
      conn.on("close", () => reject(new DeviceError("lost", "controller closed the socket")))
      conn.on("data", part => {
        bytes = Buffer.concat([bytes, typeof part === "string" ? Buffer.from(part) : part])
        if (bytes.length > limit) return fail(new DeviceError("size", "oversized reply"))
        if (!bytes.includes(10)) return
        conn.destroy()
        if (signal?.aborted) return fail(signal.reason)
        try {
          const reply = JSON.parse(bytes.toString())
          if (reply?.v !== 1 || reply.id !== id) throw new DeviceError("version", "expected matching Control API v1 reply")
          if ("error" in reply) {
            if ("result" in reply || typeof reply.error?.code !== "string" || typeof reply.error.message !== "string")
              throw new DeviceError("frame", "invalid error reply")
            unconfirmed = false
            throw new DeviceError(reply.error.code, reply.error.message)
          }
          if (!("result" in reply)) throw new DeviceError("frame", "missing result")
          resolve(reply.result)
        } catch (error) {
          reject(error instanceof DeviceError ? error : new DeviceError("frame", "invalid JSON"))
        }
      })
    }).catch(async error => {
      if (!unconfirmed) throw error
      if (!signal?.aborted) {
        const refresh = AbortSignal.timeout(500)
        await this.status(signal ? AbortSignal.any([signal, refresh]) : refresh).catch(() => {})
      }
      throw new DeviceError("uncertain", "input may have reached the key, check status before continuing")
    })
  }

  async step(signal?: AbortSignal) {
    return (await this.request<{step:number}>("step", {}, signal)).step
  }

  async status(signal?: AbortSignal) {
    if (!this.ownerAlive()) throw new DeviceError("ended", "owner exited")
    const row = await this.request<Status>("status", {}, signal)
    signal?.throwIfAborted()
    if(this.session&&row.session!==this.session)throw new DeviceError("stale","owner changed")
    if (!row?.session || !Array.isArray(row.actions)) throw new DeviceError("role", "expected a device socket")
    return row
  }

  prompt(signal?: AbortSignal) { return this.request<Prompt | null>("prompt", {}, signal) }
  pin(purpose: string) { return new Locator(this, "pin", purpose) }
  confirmation(purpose: string) { return new Locator(this, "confirmation", purpose) }
  selection(purpose: string) { return new Locator(this, "selection", purpose) }
  presence() { return new Locator(this, "presence", "button") }
  disconnect(signal?: AbortSignal) { return this.request<Status>("disconnect", {}, signal) }
  connect(signal?: AbortSignal) { return this.request<Status>("connect", {}, signal) }
  async startRecording(directory: string, signal?: AbortSignal) {
    const {session} = await this.status(signal)
    const result = await this.request<{record: string}>("record", {session, directory: resolve(directory)}, signal)
    this.recording = result.record
    return result.record
  }
  async stopRecording(signal?: AbortSignal) {
    const record = this.recording
    if (!record) throw new DeviceError("state", "this client did not start a recording")
    const {session} = await this.status(signal)
    const result = await this.request<{record: string}>("stop-recording", {session, record}, signal)
    this.recording = undefined
    return result.record
  }
  async cancelCycle(signal?: AbortSignal) {
    const {session} = await this.status(signal)
    return this.request<Status>("cancel-cycle", {session}, signal)
  }
  async cycle(count = 1, signal?: AbortSignal, intervalMs = 0, timeoutSeconds = 3600) {
    const {session, attachment} = await this.status(signal)
    return this.request<Status>("cycle", {session, attachment, count, interval: intervalMs, timeout: timeoutSeconds}, signal)
  }
  async restore(signal?: AbortSignal) {
    const {session, attachment} = await this.status(signal)
    return this.request<Status>("restore", {session, attachment}, signal)
  }
  powerCycle(signal?: AbortSignal) { return this.request<Status>("power-cycle", {}, signal) }

  async ready(options: Options = {}) {
    const signal = deadline(options)
    while (true) {
      try {
        const row = await this.status(signal)
        if (row.ready ?? Boolean(row.hid)) return row
        if (row.interfaces?.length === 0)
          throw new DeviceError("unsupported", "owner cannot observe host readiness")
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
          if (row.seq !== ++after) throw new DeviceError("gap", "non-contiguous journal")
          yield { ...row, session }
        }
      }
    } catch (e) {
      if (e instanceof DeviceError && e.code === "gap") await this.status(signal)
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
              throw new DeviceError("stale", "scheduled action belongs to a previous attachment")
            if (performance.now() >= end) throw expired
            await this.request(schedule.action, {session, attachment}, signal)
          }
          return row
        }
      }
      throw new DeviceError("lost", "event stream ended")
    }
    try {
      signal.throwIfAborted()
      if (name === "prompt") await this.prompt(signal)
      const start = await this.status(signal)
      signal.throwIfAborted()
      if (performance.now() >= end) throw expired
      if (schedule && (!Number.isFinite(schedule.delay) || schedule.delay < 0 ||
          !["disconnect","connect","power-cycle","host-reset","reset","cancel"].includes(schedule.action)))
        throw new DeviceError("invalid", "invalid transport action or delay")
      if (schedule && !start.actions.includes(schedule.action))
        throw new DeviceError("unsupported", "owner cannot perform this action")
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
    return this.find(deadline(options))
  }

  private async find(signal: AbortSignal) {
    const start = await this.key.status(signal)
    if (!start.actions.includes("prompt") || (this.kind !== "presence" && !start.actions.includes("frame")))
      throw new DeviceError("unsupported", "prompt unavailable")
    let attachment = start.attachment
    while (true) {
      const prompt = await this.key.prompt(signal)
      const now = await this.key.status(signal)
      // Firmware can expose its panel before it enumerates on USB.
      if (start.panel && attachment === 0 && now.attachment === 1) attachment = 1
      if (start.session !== now.session || attachment !== now.attachment ||
          (!now.usb && !(start.panel && attachment === 0)))
        throw new DeviceError("stale", "attachment changed")
      if (prompt && (prompt.session !== now.session || prompt.attachment !== attachment))
        throw new DeviceError("stale", "prompt belongs to a previous attachment")
      if (prompt?.kind === this.kind && prompt.purpose === this.purpose) return prompt
      await sleep(75, undefined, { signal })
    }
  }

  private async act(action: string, fields: Record<string, string>, options: Options) {
    const signal = deadline(options)
    const target = await this.find(signal)
    if (!target.actions.includes(action) || fields.choice && !target.choices?.includes(fields.choice))
      throw new DeviceError("unsupported", "action unavailable")
    let lease: string
    while (true) {
      const now = await this.key.prompt(signal)
      if (now?.request !== target.request || now.session !== target.session || now.attachment !== target.attachment)
        throw new DeviceError("stale", "prompt changed")
      try {
        lease = (await this.key.request<{lease:string}>("claim", {}, signal)).lease
        break
      } catch (e) {
        if (!(e instanceof DeviceError && e.code === "busy")) throw e
        await sleep(75, undefined, {signal})
      }
    }
    try {
      await this.key.request(action, { ...fields, lease, request: target.request }, signal)
    } finally {
      try { await this.key.request("yield", {lease}, AbortSignal.timeout(leaseCleanup)) }
      catch (e) {
        if (!(e instanceof DeviceError && ["busy", "stale"].includes(e.code))) throw e
      }
    }
    signal.throwIfAborted()
  }
  enter(pin: string, options: Options = {}) { return this.act("enter-pin", {pin}, options) }
  choose(choice: string, options: Options = {}) { return this.act("select", {choice}, options) }
  async hold(options: Options = {}) {
    if (this.kind !== "confirmation" || this.purpose !== "hold")
      throw new DeviceError("unsupported", "expected a hold confirmation")
    await this.approve(options)
  }
  approve(options: Options = {}) { return this.act("approve", {}, options) }
  deny(options: Options = {}) { return this.act("deny", {}, options) }
  touch(options: Options = {}) { return this.act("touch", {}, options) }
}

export class Button {
  private lease?: string
  private target?: { session: string, attachment: number }
  constructor(private key: Device) {}

  private async address(signal?: AbortSignal) {
    const { actions, session, attachment } = await this.key.status(signal)
    if (!actions.includes("button")) throw new DeviceError("unsupported", "enable freeButton on a button board")
    return { session, attachment }
  }
  async pressed(signal?: AbortSignal) {
    const { button } = await this.key.status(signal)
    if (typeof button !== "boolean") throw new DeviceError("unsupported", "button unavailable")
    return button
  }
  async down(signal?: AbortSignal) {
    if (this.lease) {
      await this.key.request("claim", {...this.target, lease: this.lease}, signal)
      return
    }
    const target = await this.address(signal)
    const {lease} = await this.key.request<{lease:string}>("claim", target, signal)
    this.target = target
    this.lease = lease
    try { await this.key.request("button", {...target, lease, gesture:"down"}, signal) }
    catch (error) { await this.close(); throw error }
  }
  async up(signal?: AbortSignal) {
    if (!this.lease) throw new DeviceError("stale", "no held button")
    try { await this.key.request("button", {...this.target, lease:this.lease, gesture:"up"}, signal) }
    finally { await this.close() }
  }
  async close() {
    const lease = this.lease
    this.lease = undefined
    if (!lease) return
    try { await this.key.request("yield", {...this.target, lease}, AbortSignal.timeout(leaseCleanup)) }
    catch (error) {
      if (!(error instanceof DeviceError && ["busy","stale"].includes(error.code))) throw error
    }
  }
  async click(options: {count?:number, duration?:number, interval?:number, signal?:AbortSignal} = {}) {
    const {signal, count=1, duration=120, interval=160} = options
    await this.key.request("button", {...await this.address(signal), gesture:"click", count, duration, interval}, signal)
  }
  async hold(duration: number, signal?: AbortSignal) {
    await this.key.request("button", {...await this.address(signal), gesture:"hold", duration}, signal)
  }
}
