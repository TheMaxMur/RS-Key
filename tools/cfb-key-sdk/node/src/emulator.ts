// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { mkdtemp, rm, rmdir, stat, writeFile, utimes } from "node:fs/promises"
import { tmpdir } from "node:os"
import { delimiter, isAbsolute, join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { promisify } from "node:util"
import { Device, DeviceError, type Backend, type Status } from "./device.js"

const execute = promisify(execFile)

function launcher(name = "cfbk-emu") {
  // execFile cannot execute Windows command scripts. Keep arguments out of cmd.exe.
  if (process.platform === "win32" && name === "cfbk-emu") {
    const command = (process.env.PATH ?? "").split(delimiter).filter(isAbsolute)
      .map(folder => join(folder, "cfbk-emu.exe")).find(path => existsSync(path))
    if (!command) throw new DeviceError("launcher", "put the Windows folder containing cfbk-emu.exe on PATH")
    name = command
  }
  return name
}

export interface EmulatorOptions {
  home?: string
  device?: string
  snapshot?: string
  launcher?: string
  backend?: Backend
  profile?: string
  board?: "default" | "display"
  store?: string
  restore?: string
  secrets?: string
  features?: string[]
  revision?: string
  buildId?: string
  cache?: string
  offline?: boolean
  auto?: boolean
  autoTouchMs?: number
  pcsc?: boolean
  freeButton?: boolean
  image?: string
  record?: string
  usbredir?: string
  exportOnly?: boolean
  sudoUsbip?: boolean
  /** Startup and device preparation budget, in whole seconds. */
  timeoutSeconds?: number
}

export class Emulator {
  recording?: string
  private heartbeat?: NodeJS.Timeout
  private root?: string
  private session?: string
  private key?: Device
  private constructor(private settings: Omit<EmulatorOptions, "backend"> & { backend?: Backend | "both" }) {}

  private async command(operation: string, ...args: string[]) {
    const s = this.settings
    if (operation !== "snapshot") {
      args.push("--backend", s.backend ?? "native")
      if (s.timeoutSeconds !== undefined) {
        if (!Number.isInteger(s.timeoutSeconds) || s.timeoutSeconds < 1 || s.timeoutSeconds > 3600)
          throw new RangeError("timeoutSeconds must be an integer from 1 to 3600")
        args.push("--timeout", String(s.timeoutSeconds))
      }
      for (const name of ["device","snapshot","revision","profile","board","store","restore","secrets","image","cache","record","usbredir"] as const) {
        const value = s[name]
        if (value) args.push("--" + name, value)
      }
      if (s.buildId) args.push("--build-id", s.buildId)
      if (s.features?.length) args.push("--features", s.features.join(","))
      if (s.exportOnly) args.push("--export-only")
      if (s.sudoUsbip) args.push("--sudo-usbip")
      if (s.offline) args.push("--offline")
      if (s.auto) args.push("--auto")
      if (s.autoTouchMs !== undefined) args.push("--auto-touch-ms", String(s.autoTouchMs))
      if (s.pcsc) args.push("--wait-pcsc")
      if (s.freeButton) args.push("--free-button")
    }
    const executable = launcher(s.launcher)
    try {
      const timeout = (Math.max(420, s.timeoutSeconds ?? 0) + 60) * 1000
      const result = execute(executable, [operation, ...args],
                             {timeout, env:s.home?{...process.env,CFBK_EMU_HOME:s.home}:process.env,windowsHide: true, maxBuffer: 8 * 1024 * 1024})
      if (operation === "start") {
        // The owner can inherit both pipe handles on Windows. The launcher
        // emits exactly one JSON line. Still wait for its exit status.
        const {stdout, stderr} = result.child
        stdout?.on("data", chunk => {
          if (chunk.includes("\n")) {
            stdout.destroy()
            stderr?.destroy()
          }
        })
      }
      const {stdout} = await result
      return stdout.trim() ? JSON.parse(stdout) : undefined
    } catch (error) {
      if (error instanceof Error && "stdout" in error && typeof error.stdout === "string" && error.stdout.trim()) {
        if (operation === "doctor") return JSON.parse(error.stdout)
        if (operation === "build") Object.assign(error, {results: JSON.parse(error.stdout)})
      }
      throw error
    }
  }

  static async start(settings: EmulatorOptions = {}) {
    const owner = new Emulator(settings)
    owner.root = await mkdtemp(join(tmpdir(), "cfbk-"))
    const socket = join(owner.root, "key.sock")
    try {
      const live = join(owner.root, "key.live")
      await writeFile(live, "", {flag: "wx"})
      owner.heartbeat = setInterval(() => {
        const now = new Date()
        utimes(live, now, now).catch(() => clearInterval(owner.heartbeat))
      }, 10000)
      owner.heartbeat.unref()
      const row: Status = await owner.command("start", "--control", socket,"--supervised")
      if (!row?.session) throw new DeviceError("launcher", "missing session")
      owner.session = row.session
      owner.recording = row.record ?? undefined
      owner.key = new Device(settings.device && row.control ? row.control : socket)
      owner.key.bind(row.session, owner.recording)
      return owner
    } catch (error) {
      // A killed launcher may leave a socket in this instance's private directory.
      try {
        clearInterval(owner.heartbeat)
        await rm(join(owner.root,"key.live"),{force:true})
        await rm(socket, {force: true})
        await rmdir(owner.root)
      } catch (cleanup) {
        if (error instanceof Error) Object.assign(error, {cleanup})
      }
      throw error
    }
  }

  static async attach(control: string | LibraryOptions & {name: string}) {
    let expected: string | undefined
    if (typeof control !== "string") {
      const row = await new Library(control).command("status", "--name", control.name)
      expected = row.session
      control = String(row.control)
    }
    const ref = new Emulator({})
    ref.key = new Device(control)
    const current = await ref.key.status()
    if (expected && expected !== current.session) throw new DeviceError("stale", "owner changed")
    ref.key.bind(current.session)
    ref.recording = current.record ?? undefined
    return ref
  }

  static createSaved(name:string, settings: EmulatorOptions) {
    return new Emulator(settings).command("create",name)
  }

  static doctor(settings: Omit<EmulatorOptions, "backend"> & {
    backend?: Backend | "both", build?: boolean, source?: string, usb?: boolean
  } = {}) {
    return new Emulator(settings).command("doctor", "--json",
      ...(settings.build || settings.source ? ["--build"] : []),
      ...(settings.usb ? ["--usb"] : []),
      ...(settings.source ? ["--source", settings.source] : []))
  }

  static build(settings: Omit<EmulatorOptions, "backend"> & {backend?: Backend | "both"} = {}, source?: string) {
    return new Emulator(settings).command("build", ...(source ? ["--source", source] : []))
  }
  static prepare(destination: string, settings: EmulatorOptions) {
    return new Emulator(settings).command("prepare", destination)
  }
  async snapshot(destination: string) {
    if (!this.settings.store || this.key) throw new DeviceError("state", "requires a stopped owned store")
    await this.command("snapshot", destination, "--store", this.settings.store)
  }

  get device() {
    if (!this.key) throw new DeviceError("state", "key closed")
    return this.key
  }

  async close() {
    const key = this.key
    if (!key) return
    try { await key.button.close() }
    finally {
      if (this.root && this.session) {
        clearInterval(this.heartbeat)
        const { session, attachment } = await key.status()
        if (session !== this.session) throw new DeviceError("lost", "owner changed")
        await key.request("stop", {session, attachment})
        const end = performance.now() + 60000
        while (await stat(key.socket).catch(error => {
          if (error.code !== "ENOENT") throw error
          return null
        })) {
          if (performance.now() > end) throw new DeviceError("timeout", "key did not stop")
          await sleep(50)
        }
        await rm(join(this.root,"key.live"),{force:true})
        await rmdir(this.root)
      }
      this.key = undefined
    }
  }
}

type LibraryOptions = { home?: string, launcher?: string }
type Entry = { id: string, name: string, kind: string, description?: string, process?: boolean, backend?: Backend }

export class Library {
  private closed = false
  private temporaryHome?: string
  constructor(readonly options: LibraryOptions = {}) {
    this.options = Object.freeze({...options})
  }

  static async temporary(options: LibraryOptions = {}) {
    const root = await mkdtemp(join(tmpdir(), "cfbkeys-"))
    const windows = process.platform === "win32"
    const library = new Library({...options, home: windows ? join(root, "keys") : root})
    library.temporaryHome = root
    if (windows) {
      // Let the emulator apply its private ACL when creating the library.
      try {
        await library.list()
      } catch (error) {
        await rm(root, {recursive: true, force: true})
        throw error
      }
    }
    return library
  }

  private checkOpen() {
    if (this.closed) throw new DeviceError("state", "library closed")
  }

  async command(...args: string[]) {
    this.checkOpen()
    const {home, launcher: name} = this.options
    const {stdout} = await execute(launcher(name), args, {
      env: home ? {...process.env, CFBK_EMU_HOME: home} : process.env,
      windowsHide: true, timeout: 480000, maxBuffer: 8 * 1024 * 1024,
    })
    return JSON.parse(stdout)
  }

  list(): Promise<Entry[]> { return this.command("list") }
  profiles(): Promise<Entry[]> { return this.command("profile", "list") }
  snapshots(): Promise<Entry[]> { return this.command("snapshot", "list") }
  importProfile(file: string, name: string) { return this.command("profile", "import", file, name) }
  deleteProfile(name: string, confirm: boolean) {
    if (!confirm) throw new DeviceError("confirm", "explicit confirmation required")
    return this.command("profile", "delete", name, "--yes")
  }
  importState(file: string, name: string) { return this.command("import", file, name) }

  async create(name: string, options: EmulatorOptions = {}) {
    this.checkOpen()
    return new SavedDevice(this, await Emulator.createSaved(name, {...options, ...this.options}))
  }

  async get(name: string) {
    const row = (await this.list()).find(r => r.id && (r.name.toLowerCase() === name.toLowerCase() || r.id === name))
    if (!row) throw new DeviceError("not_found", "unknown saved device")
    return new SavedDevice(this, row)
  }

  async snapshot(name: string) {
    return new Snapshot(this, await this.command("snapshot", "show", name))
  }

  async start(options: EmulatorOptions = {}) {
    this.checkOpen()
    return Emulator.start({...options, ...this.options})
  }

  async close() {
    if (this.closed || !this.temporaryHome) return
    if ((await this.list()).some(row => row.process))
      throw new DeviceError("busy", "stop all keys in this library first")
    await rm(this.temporaryHome, {recursive: true})
    this.closed = true
  }
}

class Reference {
  constructor(readonly library: Library, public info: Entry) {}
  get id() { return this.info.id }
  private get prefix() { return this.info.kind === "snapshots" ? ["snapshot"] : [] }
  async rename(name: string) {
    this.info = await this.library.command(...this.prefix, "rename", this.id, name)
  }
  delete(confirm: boolean) {
    if (!confirm) throw new DeviceError("confirm", "explicit confirmation required")
    return this.library.command(...this.prefix, "delete", this.id, "--yes")
  }
  export(file: string) {
    const flags = this.prefix.length ? ["--snapshot"] : []
    return this.library.command("export", this.id, ...flags, "--output", file)
  }
}

export class SavedDevice extends Reference {
  start(options: EmulatorOptions = {}) { return this.library.start({...options, device: this.id}) }
  async snapshot(name: string) {
    return new Snapshot(this.library, await this.library.command("snapshot", "create", this.id, name))
  }
  async clone(name: string) {
    return new SavedDevice(this.library, await this.library.command("clone", this.id, name))
  }
  restore(name: string, confirm: boolean) {
    if (!confirm) throw new DeviceError("confirm", "explicit confirmation required")
    return this.library.command("restore", this.id, "--snapshot", name, "--yes")
  }
}
export class Snapshot extends Reference {
  async describe(text: string) {
    this.info = await this.library.command("snapshot", "describe", this.id, text)
  }
  fork(options: EmulatorOptions = {}) { return this.library.start({...options, snapshot: this.id}) }
  create(name: string) { return this.library.create(name, {snapshot: this.id}) }
}
