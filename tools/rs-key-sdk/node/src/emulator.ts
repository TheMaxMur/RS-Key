// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { mkdtemp, rmdir, stat } from "node:fs/promises"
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
}

export class Emulator {
  recording?: string
  private root?: string
  private session?: string
  private key?: Device
  private constructor(private settings: EmulatorOptions) {}

  private async command(operation: string, ...args: string[]) {
    const s = this.settings
    if (operation !== "snapshot") {
      args.push("--backend", s.backend ?? "native")
      for (const name of ["profile","board","store","restore","secrets","image","cache","record","usbredir"] as const) {
        const value = s[name]
        if (value) args.push("--" + name, value)
      }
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
    const {stdout} = await execute(executable, [operation, ...args],
                                  {timeout: 480000, windowsHide: true})
    return stdout.trim() ? JSON.parse(stdout) : undefined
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
      await rmdir(owner.root)
      throw error
    }
  }

  static async attach(control: string) {
    const ref = new Emulator({})
    ref.key = new Device(control)
    ref.recording = (await ref.key.status()).record ?? undefined
    return ref
  }

  static build(settings: EmulatorOptions = {}, source?: string) {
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
