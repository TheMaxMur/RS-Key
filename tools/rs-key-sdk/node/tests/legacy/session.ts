// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { mkdtemp, mkdir, rm } from "node:fs/promises"
import { join } from "node:path"
import { Device, DeviceError, type Backend, type Options, type Transport } from "../../dist/device.js"
import { Guest } from "./guest.js"
import { Owner } from "./owner.js"
import { Run } from "./results.js"

export interface Settings {
  launcher?: string
  backend?: Backend
  transport?: Transport
  manual?: boolean
  freeButton?: boolean
  pcsc?: boolean
  profile?: string
  secrets?: string
  store?: string
  restore?: string
  artifacts?: string
  trace?: "on" | "off" | "retain-on-failure"
  require?: string[]
  timeout?: number
}

export class Session {
  readonly device: Device
  tracePath?: string
  private owner?: Owner
  private service = false
  private closed = false
  private constructor(private settings: Settings, private root: string, socket?: string) {
    this.device = new Device(socket ?? join(root, "ctl"), () => !this.closed && !this.owner?.ended)
  }

  static async create(settings: Settings = {}) {
    if (settings.trace && settings.trace !== "off" && !settings.artifacts)
      throw new DeviceError("invalid", "tracing requires an artifacts directory")
    return new Session({...settings}, await mkdtemp("/tmp/rsk-node-"))
  }

  static async attach(path: string) {
    const session = new Session({}, "", path)
    await session.device.status()
    return session
  }

  private command() {
    if (this.closed || !this.root) throw new DeviceError("forbidden", "requires an open owned session")
    if (this.owner && !this.owner.ended) throw new DeviceError("busy", "owner already running")
    const s = this.settings
    const args = [s.launcher ?? "rs-key-lab", "--control", this.device.socket, "--backend", s.backend ?? "native",
                  "--transport", s.transport ?? "usbip", "--store", s.store ?? join(this.root, "key")]
    if (s.timeout !== undefined) args.push("--timeout", String(Math.ceil(s.timeout / 1000)))
    if (s.freeButton) args.push("--free-button")
    else if (s.manual) args.push("--manual")
    if (s.pcsc) args.push("--wait-pcsc")
    for (const action of s.require ?? []) args.push("--require-action", action)
    if (!this.owner) {
      if (s.profile) args.push("--profile", s.profile)
      if (s.secrets) args.push("--secrets", s.secrets)
      if (s.restore) args.push("--restore", s.restore)
    }
    return args
  }

  async serve(options: Options = {}) {
    const args = this.command()
    const s = this.settings
    if (s.trace && s.trace !== "off" && s.artifacts) {
      await mkdir(s.artifacts, {recursive: true, mode: 0o700})
      const root = await mkdtemp(join(s.artifacts, "device-"))
      args.push("--results", root, "--trace", s.trace)
      this.tracePath = join(root, s.backend ?? "native", "1", "trace.zip")
    }
    this.owner = new Owner([...args, "device", "serve"])
    try {
      await this.device.ready(options)
      this.service = true
      return this.device
    } catch (e) {
      await this.owner.cancel()
      throw e
    }
  }

  private async launch(command: string[], repeat = 1) {
    if (!Number.isSafeInteger(repeat) || repeat < 1) throw new DeviceError("invalid", "invalid repeat count")
    const s = this.settings
    const base = s.artifacts ?? this.root
    await mkdir(base, {recursive: true, mode: 0o700})
    const path = await mkdtemp(join(base, "run-"))
    const args = this.command()
    args.push("--results", join(path, "results"))
    if (s.trace && s.trace !== "off") args.push("--trace", s.trace)
    this.service = false
    this.owner = new Owner([...args, ...command])
    return new Run(this.owner, path, s.backend ?? "native", s.transport ?? "usbip", repeat)
  }

  withKey(argv: string[]) { return this.launch(["with-key", "--", ...argv]) }
  async guest(options: Options & {input?: string} = {}) {
    this.command()
    const path = await mkdtemp(join(this.root, "guest-"))
    const run = await this.launch(["--guest-channel", path, ...(options.input ? ["--input",options.input] : []), "guest"])
    const guest = new Guest(run, path, this.settings.backend ?? "native", this.settings.transport ?? "usbip")
    await guest.ready(options)
    return guest
  }
  execMany(commands: string[][]) {
    if (!Array.isArray(commands) || !commands.length || commands.some(
      cmd => !Array.isArray(cmd) || !cmd.length || cmd.some(arg => typeof arg !== "string")))
      throw new DeviceError("invalid", "expected non-empty argument lists")
    const script = [
      "import json, subprocess, sys",
      "for argv in json.loads(sys.argv[1]):",
      "    code = subprocess.call(argv)",
      "    if code: sys.exit(code if code > 0 else 128 - code)"
    ].join("\n")
    return this.exec(["python3", "-c", script, JSON.stringify(commands)])
  }
  exec(argv: string[]) { return this.launch(["exec", "--", ...argv]) }
  run(image: string, argv: string[] = [], repeat = 1) {
    return this.launch(["--repeat", String(repeat), "run", image, ...(argv.length ? ["--", ...argv] : [])], repeat)
  }

  async close() {
    if (this.closed) return
    try {
      if (this.service && this.owner?.ended) throw new DeviceError("lost", "key owner exited early")
      if (this.owner && !this.owner.ended) {
        if (this.service) {
          try { await this.device.request("stop") }
          catch (error) { await this.owner.cancel(); throw error }
          if (await this.owner.done !== 0) throw new DeviceError("cleanup", "key detach failed")
        } else await this.owner.cancel()
      }
    } finally {
      this.closed = true
      if (this.root) await rm(this.root, {recursive:true, force:true})
    }
  }
}
