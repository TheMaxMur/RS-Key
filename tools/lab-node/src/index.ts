// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

export * from "./emulator.js"
import { spawn, type ChildProcess } from "node:child_process"
import { mkdtemp, mkdir, readFile, rm, rename, writeFile, access } from "node:fs/promises"
import { setTimeout as sleep } from "node:timers/promises"
import { join } from "node:path"
import { Device, deadline, LabError, type Backend, type Options, type Transport } from "./device.js"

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

export class RunError extends LabError {
  constructor(code: string, message: string, public results: Result[]) { super(code, message) }
}

function metadata(row: Record<string, unknown>) {
  return typeof row?.kind === "string" && typeof row.message === "string"
    && typeof row.seconds === "number" && Number.isFinite(row.seconds) && row.seconds >= 0
}

class Owner {
  child: ChildProcess
  done: Promise<number>
  ended = false
  constructor(args: string[], env?: NodeJS.ProcessEnv) {
    this.child = spawn(args[0], args.slice(1), {env, stdio: env ? "inherit" : "ignore"})
    this.done = new Promise((resolve, reject) => {
      this.child.once("error", reject)
      this.child.once("close", code => resolve(code ?? 130))
    })
    this.done.then(() => this.ended = true, () => this.ended = true)
  }

  async cancel() {
    if (this.ended) {
      await this.done
      return
    }
    this.child.kill("SIGTERM")
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 10000)
    try { await this.done }
    finally { clearTimeout(timer) }
  }
}

async function readResult(path: string, backend: Backend, transport: Transport, round: number): Promise<Result> {
  const data = JSON.parse(await readFile(join(path, "result.json"), "utf8"))
  if (!metadata(data) || data.stdout !== "stdout" || data.stderr !== "stderr" || data.backend !== backend ||
      data.transport !== transport || data.round !== round || !Number.isInteger(data.code))
    throw new LabError("launcher", "invalid round")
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
      throw new LabError("invalid", "tracing requires an artifacts directory")
    return new Session({...settings}, await mkdtemp("/tmp/rsk-node-"))
  }

  static async attach(path: string) {
    const session = new Session({}, "", path)
    await session.device.status()
    return session
  }

  private command() {
    if (this.closed || !this.root) throw new LabError("forbidden", "requires an open owned session")
    if (this.owner && !this.owner.ended) throw new LabError("busy", "owner already running")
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
    if (!Number.isSafeInteger(repeat) || repeat < 1) throw new LabError("invalid", "invalid repeat count")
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
      throw new LabError("invalid", "expected non-empty argument lists")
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
      if (this.service && this.owner?.ended) throw new LabError("lost", "key owner exited early")
      if (this.owner && !this.owner.ended) {
        if (this.service) {
          try { await this.device.request("stop") }
          catch (error) { await this.owner.cancel(); throw error }
          if (await this.owner.done !== 0) throw new LabError("cleanup", "key detach failed")
        } else await this.owner.cancel()
      }
    } finally {
      this.closed = true
      if (this.root) await rm(this.root, {recursive:true, force:true})
    }
  }
}

export class Lab {
  constructor(readonly launcher = "rs-key-lab") {}
  session(settings: Settings = {}) { return Session.create({...settings,launcher:this.launcher}) }
  environment() { return new Environment(this.launcher) }
}

export class Environment {
  constructor(private launcher?: string) {}
  private clients = new Set<Owner>()
  key(name: string) {
    const session = this.sessions.get(name)
    if (!session || this.closed) throw new LabError("state", "unknown key or closed environment")
    return session.device
  }
  async start(argv: string[], name: string, options: Options = {}) {
    const key = this.key(name)
    const status = await key.status(options.signal)
    if (this.closed || !status.usb || !status.hid) throw new LabError("state", "key disconnected")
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
    if (!name || this.closed || this.sessions.has(name)) throw new LabError("state", "unavailable key name")
    const session = await Session.attach(control)
    if (this.closed || this.sessions.has(name)) {
      await session.close()
      throw new LabError("state", "environment closed or key name already taken")
    }
    this.sessions.set(name, session)
    return session.device
  }
  async addKey(name: string, settings: Settings = {}, options: Options = {}) {
    if (this.closed) throw new LabError("state", "environment closed")
    if (!name || this.sessions.has(name)) throw new LabError("invalid", "duplicate or empty key name")
    const session = await Session.create({launcher:this.launcher, ...settings})
    if (this.closed || this.sessions.has(name)) {
      await session.close()
      throw new LabError("state", "environment closed or key name already taken")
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

export class Guest {
  private state: "open" | "pending" | "closed" = "open"
  private number = 1

  constructor(private run: Run, private path: string, private backend: Backend, private transport: Transport) {}

  private async waitFor(path: string, signal?: AbortSignal) {
    for (;;) {
      signal?.throwIfAborted()
      if (this.run.ended) {
        await this.run.toSucceed()
        throw new LabError("lost", "guest exited before replying")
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
    if (Buffer.byteLength(data) > 65536) throw new LabError("size","guest argument list exceeds 64 KiB")
    const tmp = join(this.path, "request.tmp")
    await writeFile(tmp, data, {flag:"wx",mode:0o600})
    await rename(tmp, join(this.path, "request-" + this.number))
  }

  async exec(argv: string[], options: Options = {}) {
    if (this.state !== "open") throw new LabError("state","guest closed or command pending")
    if (!Array.isArray(argv) || !argv.length || argv.some(a => typeof a !== "string" || a.includes("\0")))
      throw new LabError("invalid","expected a guest argument list")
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
      throw new LabError("busy","guest command pending")
    }
    this.state = "closed"
    try {
      await this.submit(null)
      await this.run.toSucceed(options)
    } catch (e) { await this.cancel(); throw e }
  }
}
