// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { DeviceError, type Options } from "../../dist/device.js"
import { Owner } from "./owner.js"
import { Session, type Settings } from "./session.js"

export class Environment {
  constructor(private launcher?: string) {}
  private clients = new Set<Owner>()
  key(name: string) {
    const session = this.sessions.get(name)
    if (!session || this.closed) throw new DeviceError("state", "unknown key or closed environment")
    return session.device
  }
  async start(argv: string[], name: string, options: Options = {}) {
    const key = this.key(name)
    const status = await key.status(options.signal)
    if (this.closed || !status.usb || !status.hid) throw new DeviceError("state", "key disconnected")
    const env: NodeJS.ProcessEnv = {...process.env, RSK_LAB_HID: status.hid,
      RSK_LAB_BACKEND: status.backend, RSK_LAB_CONTROL: key.socket}
    for (const field of ["RSK_LAB_READER","RSK_LAB_LIVE_HID","RSK_LAB_OTP_HID","RSK_LAB_USB"])
      delete env[field]
    if (status.reader) env.RSK_LAB_READER = status.reader
    const client = new Owner(argv, env)
    this.clients.add(client)
    const forget = () => this.clients.delete(client)
    client.done.then(forget, forget)
    return client
  }
  async run(argv: string[], name: string, options: Options = {}) {
    const timeout = AbortSignal.timeout(options.timeout ?? 180000)
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
    const client = await this.start(argv, name, {signal})
    const cancel = () => client.child.kill("SIGTERM")
    signal.addEventListener("abort", cancel, {once:true})
    try {
      signal.throwIfAborted()
      return await Promise.race([client.done, new Promise<never>((_, reject) =>
        signal.addEventListener("abort", () => reject(signal.reason), {once:true}))])
    } finally {
      signal.removeEventListener("abort", cancel)
      await client.cancel()
    }
  }
  tracePath(name: string) { return this.sessions.get(name)?.tracePath }
  private sessions = new Map<string, Session>()
  private closed = false
  async attachKey(name: string, control: string) {
    if (!name || this.closed || this.sessions.has(name)) throw new DeviceError("state", "unavailable key name")
    const session = await Session.attach(control)
    if (this.closed || this.sessions.has(name)) {
      await session.close()
      throw new DeviceError("state", "environment closed or key name already taken")
    }
    this.sessions.set(name, session)
    return session.device
  }
  async addKey(name: string, settings: Settings = {}, options: Options = {}) {
    if (this.closed) throw new DeviceError("state", "environment closed")
    if (!name || this.sessions.has(name)) throw new DeviceError("invalid", "duplicate or empty key name")
    const session = await Session.create({launcher:this.launcher, ...settings})
    if (this.closed || this.sessions.has(name)) {
      await session.close()
      throw new DeviceError("state", "environment closed or key name already taken")
    }
    this.sessions.set(name, session)
    try { return await session.serve(options) }
    catch (e) { this.sessions.delete(name); await session.close(); throw e }
  }
  async close() {
    this.closed = true
    const clients = await Promise.allSettled([...this.clients].map(client => client.cancel()))
    const outcomes = [...clients, ...await Promise.allSettled([...this.sessions.values()].map(s => s.close()))]
    this.sessions.clear()
    const failed = outcomes.find(r => r.status === "rejected")
    if (failed) throw failed.reason
  }
}
