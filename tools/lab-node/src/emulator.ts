// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

export * from "./device.js"
import { execFile } from "node:child_process"
import { existsSync } from "node:fs"
import { mkdtemp, rmdir, stat } from "node:fs/promises"
import { tmpdir } from "node:os"
import { basename, delimiter, dirname, isAbsolute, join } from "node:path"
import { setTimeout as sleep } from "node:timers/promises"
import { promisify } from "node:util"
import { Device, LabError, type Backend, type Status } from "./device.js"

const execute = promisify(execFile)

function launcher(name = "rsk-emu") {
  // execFile cannot execute Windows command scripts. Keep arguments out of cmd.exe.
  if (process.platform === "win32" && name === "rsk-emu") {
    const command = (process.env.PATH ?? "").split(delimiter).filter(isAbsolute)
      .map(folder => join(folder, "rsk-emu.cmd")).find(path => existsSync(path))
    if (!command) throw new LabError("launcher", "put the Windows folder containing rsk-emu.cmd on PATH")
    name = command
  }
  if (basename(name).toLowerCase() === "rsk-emu.cmd") name = join(dirname(name), "emulator.py")
  return name.endsWith(".py") ? ["python", "-B", name] : [name]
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
  auto?: boolean
  pcsc?: boolean
  freeButton?: boolean
}

export class Emulator {
  private root?: string
  private session?: string
  private key?: Device
  private constructor(private settings: EmulatorOptions) {}

  private async command(operation: string, ...args: string[]) {
    const s = this.settings
    if (operation !== "snapshot") {
      args.push("--backend", s.backend ?? "native")
      for (const name of ["profile","board","store","restore","secrets"] as const) {
        const value = s[name]
        if (value) args.push("--" + name, value)
      }
      if (s.features?.length) args.push("--features", s.features.join(","))
      if (s.auto) args.push("--auto")
      if (s.pcsc) args.push("--wait-pcsc")
      if (s.freeButton) args.push("--free-button")
    }
    const [executable, ...prefix] = launcher(s.launcher)
    const {stdout} = await execute(executable, [...prefix, operation, ...args],
                                  {timeout: 480000, windowsHide: true})
    return stdout.trim() ? JSON.parse(stdout) : undefined
  }

  static async start(settings: EmulatorOptions = {}) {
    const owner = new Emulator(settings)
    owner.root = await mkdtemp(join(tmpdir(), "rsk-"))
    const socket = join(owner.root, "key.sock")
    try {
      const row: Status = await owner.command("start", "--control", socket)
      if (!row?.session) throw new LabError("launcher", "missing session")
      owner.session = row.session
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
    await ref.key.status()
    return ref
  }

  static build(settings: EmulatorOptions = {}) {
    return new Emulator(settings).command("build")
  }
  static prepare(destination: string, settings: EmulatorOptions) {
    return new Emulator(settings).command("prepare", destination)
  }
  async snapshot(destination: string) {
    if (!this.settings.store || this.key) throw new LabError("state", "requires a stopped owned store")
    await this.command("snapshot", destination, "--store", this.settings.store)
  }

  get device() {
    if (!this.key) throw new LabError("state", "key closed")
    return this.key
  }

  async close() {
    const key = this.key
    if (!key) return
    try { await key.button.close() }
    finally {
      if (this.root && this.session) {
        const { session, attachment } = await key.status()
        if (session !== this.session) throw new LabError("lost", "owner changed")
        await key.request("stop", {session, attachment})
        const end = performance.now() + 60000
        while (await stat(key.socket).catch(error => {
          if (error.code !== "ENOENT") throw error
          return null
        })) {
          if (performance.now() > end) throw new LabError("timeout", "key did not stop")
          await sleep(50)
        }
        await rmdir(this.root)
      }
      this.key = undefined
    }
  }
}
