// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { mkdtemp, rm, rmdir, stat } from "node:fs/promises"
import { tmpdir } from "node:os"
import { delimiter, isAbsolute, join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { promisify } from "node:util"
import { Device, DeviceError, type Backend, type Status } from "./device.js"

const execute = promisify(execFile)

function launcher(name = "rsk-emu") {
  // execFile cannot execute Windows command scripts. Keep arguments out of cmd.exe.
  if (process.platform === "win32" && name === "rsk-emu") {
    const command = (process.env.PATH ?? "").split(delimiter).filter(isAbsolute)
      .map(folder => join(folder, "rsk-emu.exe")).find(path => existsSync(path))
    if (!command) throw new DeviceError("launcher", "put the Windows folder containing rsk-emu.exe on PATH")
    name = command
  }
  return name
}

export interface EmulatorOptions {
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
      for (const name of ["revision","profile","board","store","restore","secrets","image","cache","record","usbredir"] as const) {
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
                             {timeout, windowsHide: true, maxBuffer: 8 * 1024 * 1024})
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
    owner.root = await mkdtemp(join(tmpdir(), "rsk-"))
    const socket = join(owner.root, "key.sock")
    try {
      const row: Status = await owner.command("start", "--control", socket)
      if (!row?.session) throw new DeviceError("launcher", "missing session")
      owner.session = row.session
      owner.recording = row.record ?? undefined
      owner.key = new Device(socket)
      return owner
    } catch (error) {
      // A killed launcher may leave a socket in this instance's private directory.
      try {
        await rm(socket, {force: true})
        await rmdir(owner.root)
      } catch (cleanup) {
        if (error instanceof Error) Object.assign(error, {cleanup})
      }
      throw error
    }
  }

  static async attach(control: string) {
    const ref = new Emulator({})
    ref.key = new Device(control)
    ref.recording = (await ref.key.status()).record ?? undefined
    return ref
  }

  static doctor(settings: Omit<EmulatorOptions, "backend"> & {
    backend?: Backend | "both", build?: boolean, source?: string
  } = {}) {
    return new Emulator(settings).command("doctor", "--json",
      ...(settings.build || settings.source ? ["--build"] : []),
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
        await rmdir(this.root)
      }
      this.key = undefined
    }
  }
}
