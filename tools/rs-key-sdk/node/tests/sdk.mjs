// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { test } from "node:test"
import assert from "node:assert/strict"
import { createServer } from "node:net"
import { once } from "node:events"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { createInterface } from "node:readline"
import { Device, Emulator } from "@rs-key/sdk"
import { Lab, Session, Environment, Guest, Run } from "../dist/legacy/index.js"

test("the public SDK has one device type and no framework requirement", async () => {
  assert.equal("Lab" in await import("@rs-key/sdk"), false)
  const session = await new Lab().session()
  try {
    assert.ok(session.device instanceof Device)
    assert.equal(typeof Emulator.start, "function")
  } finally {
    await session.close()
  }
})

const examples = JSON.parse(await readFile(new URL("../../contracts/examples.json", import.meta.url)))

test("start waits for launcher exit but not for inherited output handles", {skip: process.platform === "win32"}, async t => {
  const dir = await mkdtemp("/tmp/rs-key-launcher-")
  t.after(() => rm(dir, {recursive:true, force:true}))
  const exe = dir + "/launcher"
  await writeFile(exe, `#!/bin/sh
[ "$2" = "--control" ] || exit 1
touch "$3"
sleep 4 &
printf '{"session":"owner"}\\n'
exit 9
`, {mode:0o700})
  const start = performance.now()
  await assert.rejects(Emulator.start({launcher:exe}), error => error.code === 9)
  assert.ok(performance.now() - start < 3000, "waited for the owner")
})

async function controller(t, respond) {
  const dir = await mkdtemp("/tmp/rs-key-sdk-")
  const server = createServer(conn => {
    createInterface({input: conn}).once("line", line => {
      const row = JSON.parse(line)
      assert.equal(row.v, 1)
      conn.end(JSON.stringify({id: row.id, v: 1, ...respond(row)}) + "\n")
    })
  })
  t.after(async () => {
    server.close()
    await once(server, "close")
    await rm(dir, {recursive:true, force:true})
  })
  server.listen(dir + "/key")
  await once(server, "listening")
  return new Device(dir + "/key")
}

test("an observer never stops another owner", async t => {
  const key = await controller(t, () => ({result: examples.status}))
  const observer = await Session.attach(key.socket)
  await observer.close()
  assert.equal((await key.status()).future_field, true)
})

test("one cursor covers the entire action, including an immediate event", async t => {
  const rows = []
  const key = await controller(t, row => {
    if (row.action === "status") return {result: examples.status}
    if (row.action === "disconnect") {
      rows.push({...examples.event, event: "disconnected"})
      return {result: examples.status}
    }
    assert.equal(row.after, 2)
    return {result: rows}
  })
  const event = await key.expectEvent("disconnected", () => key.disconnect())
  assert.equal(event.seq, 3)
  assert.equal(event.session, examples.status.session)
})

test("a panel can start before its first USB attachment", async t => {
  let polls = 0, inputs = 0
  const key = await controller(t, row => {
    switch (row.action) {
      case "status":
        return {result: {...examples.status, panel:true, usb:polls >= 2, attachment:polls >= 2 ? 1 : 0,
                         actions:["prompt","frame","claim","yield"]}}
      case "prompt": return {result: ++polls >= 2 ? examples.prompt : null}
      case "claim": return {result:{lease:"test"}}
      case "yield": return {result:{}}
      case "enter-pin": inputs++; return {result:{}}
    }
  })
  await key.pin("fido").enter("fixture", {timeout: 2000})
  assert.equal(inputs, 1)
})

test("a long locator action does not inherit a shorter nested wait", async t => {
  const timer = AbortSignal.timeout.bind(AbortSignal)
  // Compress only the default wait. The requested budget and cleanup stay real.
  t.mock.method(AbortSignal, "timeout", ms => timer(ms === 180000 ? 1 : ms))
  let polls = 0
  const key = await controller(t, row => {
    switch (row.action) {
      case "status": return {result:{...examples.status, actions:["prompt","frame","claim","yield"]}}
      case "prompt": return {result: ++polls === 1 ? null : examples.prompt}
      case "claim": return {result:{lease:"test"}}
      case "yield": return {result:{}}
      case "enter-pin": return {result:{}}
    }
  })
  await key.pin("fido").enter("fixture", {timeout: 240000})
})

test("a prompt cannot cross a reconnect or an owner change", async t => {
  for (const change of [{attachment:2}, {session:"new"}, {usb:false}]) {
    let queries = 0
    const key = await controller(t, row => {
      if (row.action === "prompt") return {result:examples.prompt}
      assert.equal(row.action, "status")
      return {result:{...examples.status, actions:["prompt","frame"], ...(++queries > 1 ? change : {})}}
    })
    await assert.rejects(key.pin("fido").enter("fixture"), {code:"stale"})
  }
})

test("a stale prompt fails without a second input", async t => {
  let inputs = 0
  const key = await controller(t, row => {
    switch (row.action) {
      case "status": return {result: {...examples.status, actions: ["prompt","claim","frame","yield"]}}
      case "prompt": return {result: examples.prompt}
      case "claim": return {result: {lease:"test"}}
      case "yield": return {result: {}}
      default:
        inputs++
        return {error: examples.error}
    }
  })
  await assert.rejects(key.pin("fido").enter("fixture"), {code:"stale"})
  assert.equal(inputs,1)
})

test("reject mismatched response and respect an aborted observation", async t => {
  const key = await controller(t, () => ({v:2, result: examples.status}))
  await assert.rejects(key.status(), {code:"version"})
  const cancel = new AbortController()
  cancel.abort()
  await assert.rejects(key.ready({signal:cancel.signal}), {name:"AbortError"})
})

test("failed startup preserves the launch error and releases the name", async () => {
  const env = new Environment()
  for (let i=0; i<2; ++i)
    await assert.rejects(env.addKey("A", {launcher: "/does-not-exist/rs-key-lab"}), {code: "ENOENT"})
  await env.close()
  await assert.rejects(env.addKey("A"), {code: "state"})
})

test("Playwright attaches USB metadata and the trace to their owning steps", async t => {
  const {test: base} = await import("@playwright/test")
  const links = []
  t.mock.method(base, "extend", fixtures => fixtures)
  t.mock.method(base, "step", (title, body) => body({
    attach: (name, data) => links.push([title, name, data])
  }))
  t.mock.method(Emulator, "start", async () => ({
    recording: "reports/session", device: {status: () => examples.status}, close: async () => {}
  }))
  const {test: fixture} = await import("@rs-key/sdk/playwright")
  const info = {outputPath: () => "reports", testId: "usb", workerIndex: 2, retry: 1, annotations: []}
  await fixture.securityKey({keyOptions: {trace: "on"}}, async () => {}, info)
  assert.deepEqual(links.map(([step, name]) => [step, name]), [
    ["Attach virtual USB key", "rs-key-usb"],
    ["Detach virtual USB key", "rs-key-interval"],
    ["Detach virtual USB key", "rs-key-report"],
    ["Detach virtual USB key", "rs-key-trace"]
  ])
  assert.equal(JSON.parse(links[0][2].body).firstEvent, examples.status.seq)
  assert.deepEqual(JSON.parse(links[1][2].body), {
    testId: "usb", worker: 2, attempt: 1, session: examples.status.session,
    firstEvent: examples.status.seq, lastEvent: examples.status.seq
  })
  assert.equal(links[2][2].path, "reports/session/index.html")
  assert.equal(links[3][2].path, "reports/session/trace.zip")
  links.length = 0
  Emulator.start.mock.mockImplementation(async () => ({
    recording: "reports/session", device: {status: () => examples.status},
    close: async () => { throw new Error("cleanup failed") }
  }))
  await assert.rejects(fixture.securityKey({keyOptions: {trace: "retain-on-failure"}},
    async () => {}, info), /cleanup failed/)
  assert.equal(links.at(-1)[1], "rs-key-trace")
  links.length = 0
  let reads = 0, closed = false
  Emulator.start.mock.mockImplementation(async () => ({
    device: {status() {
      if (++reads === 2) throw new Error("owner disappeared")
      return examples.status
    }}, close: async () => { closed = true }
  }))
  await assert.rejects(fixture.securityKey({keyOptions: {}}, async () => {}, info), /owner disappeared/)
  assert.equal(closed, true)
  assert.equal(links.at(-1)[1], "rs-key-interval")
  assert.equal(JSON.parse(links.at(-1)[2].body).lastEvent, null)
})

test("event deadline covers both the request and a slow action", async t => {
  const key = await controller(t, row => ({result: row.action === "status" ? examples.status : [examples.event]}))
  let calls = 0
  let signal
  await assert.rejects(key.expectEvent("prompt", async stop => {
    calls++
    signal = stop
    await new Promise(resolve => setTimeout(resolve, 200))
  }, {timeout: 80}), {name: "TimeoutError"})
  assert.equal(calls, 1)
  assert.ok(signal.aborted)
})

test("busy claim can be retried, input cannot", async t => {
  let claims = 0, inputs = 0
  const key = await controller(t, row => {
    switch (row.action) {
      case "status": return {result: {...examples.status, actions: ["prompt","claim","frame","yield"]}}
      case "prompt": return {result: examples.prompt}
      case "claim": return ++claims === 1 ? {error:{code:"busy",message:"owned"}} : {result:{lease:"test"}}
      case "yield": return {result: {}}
      default: inputs++
        return {result: {}}
    }
  })
  await key.pin("fido").enter("fixture", {timeout:1000})
  assert.equal(claims, 2)
  assert.equal(inputs, 1)
})

test("consume v1 extensions and validate mandatory fields", async t => {
  const {mkdir, writeFile} = await import("node:fs/promises")
  const dir = await mkdtemp("/tmp/rs-key-sdk-")
  t.after(() => rm(dir, {recursive:true, force:true}))
  const folder = dir + "/results/native"
  await mkdir(folder+"/1", {recursive:true})
  await writeFile(folder+"/1/stdout", "saved")
  await writeFile(folder+"/1/stderr", "")
  const read = async (round, session=examples.session) => {
    await writeFile(folder+"/1/result.json", JSON.stringify(round))
    await writeFile(folder+"/session.json", JSON.stringify(session))
    return new Run({done: Promise.resolve(125)}, dir, "native", "usbip", 1).wait()
  }
  const [result] = await read(examples.round)
  assert.equal(result.code,125)
  assert.equal(result.stdout.toString(),"saved")
  for (const change of [{message:undefined},{seconds:-1},{kind:4},{stdout:"other"},{code:true}])
    await assert.rejects(read({...examples.round,...change}), {code:"launcher"})
  await assert.rejects(read(examples.round, {...examples.session, status:true}), {code:"launcher"})
})

test("schedule against the matching attachment once and bound the delay", async t => {
  const {after} = await import("@rs-key/sdk")
  const sent = []
  const key = await controller(t, row => {
    if (row.action === "status") return {result:{...examples.status, actions:["disconnect"]}}
    if (row.action === "events") return {result:[{...examples.event,event:"ready"}]}
    sent.push(row)
    return {result:{}}
  })
  const step = await after(key, "ready", "disconnect", () => {}, {timeout: 1000})
  assert.equal(step.attachment, 1)
  assert.equal(sent[0].session, examples.status.session)
  await assert.rejects(after(key, "ready", "disconnect", () => {}, {timeout:100, delay:500}), {name:"TimeoutError"})
  assert.equal(sent.length, 1)
})

test("execMany stops at the first failing command in one invocation", async t => {
  const s = await Session.create()
  t.after(() => s.close())
  s.exec = args => args
  const args = s.execMany([["true"],["false"],["echo","unreachable"]])
  const {spawnSync} = await import("node:child_process")
  const child = spawnSync(args[0],args.slice(1))
  assert.equal(child.status,1)
  assert.equal(child.stdout.length,0)
  assert.throws(() => s.execMany([[]]))
})

test("guest separates a client 125 from owner loss and cancels pending work", async t => {
  const {mkdir, writeFile} = await import("node:fs/promises")
  const path = await mkdtemp("/tmp/rs-key-sdk-")
  t.after(() => rm(path, {recursive:true, force:true}))
  let cancelled = 0
  const run = {ended:false, cancel: async () => ++cancelled, toSucceed: async () => []}
  const guest = new Guest(run,path,"native","usbip")
  await mkdir(path+"/1")
  await writeFile(path+"/1/stdout","yes")
  await writeFile(path+"/1/stderr","")
  await writeFile(path+"/1/result.json",JSON.stringify(examples.round))
  const first = await guest.exec(["false"])
  assert.equal(first.code,125)
  assert.equal(first.stdout.toString(),"yes")
  const pending = guest.exec(["true"])
  await assert.rejects(guest.exec(["true"]), {code:"state"})
  run.ended = true
  await assert.rejects(pending,{code:"lost"})
  assert.equal(cancelled,1)
})

test("the Windows package keeps SDK paths out of the command interpreter", async t => {
  const {writeFile} = await import("node:fs/promises")
  const folder = await mkdtemp("/tmp/RS-Key Emulator ")
  t.after(() => rm(folder, {recursive:true, force:true}))
  const launcher = folder + "/rsk-emu.exe"
  await writeFile(launcher, "#!/usr/bin/env node\nconsole.log(JSON.stringify(process.argv.slice(2)))", {mode:0o700})
  const probe = await Emulator.doctor({launcher, revision: "feature/usb", build: true, backend: "both"})
  assert.deepEqual(probe.slice(0, 3), ["doctor", "--json", "--build"])
  assert.equal(probe[probe.indexOf("--backend") + 1], "both")
  assert.equal(probe[probe.indexOf("--revision") + 1], "feature/usb")
  const args = await Emulator.build({launcher, profile:"A & B.toml"})
  assert.equal(args[0], "build")
  assert.equal(args[args.indexOf("--profile")+1], "A & B.toml")
})

test("a borrowed emulator releases only its own button lease", async t => {
  const commands = []
  const key = await controller(t, request => {
    commands.push(request)
    if (request.action === "status") return {result:{...examples.status, actions:["button"]}}
    if (request.action === "claim") return {result:{lease:"owner"}}
    return {result:{}}
  })
  const ref = await Emulator.attach(key.socket)
  await ref.device.button.down()
  await ref.close()
  assert.deepEqual(commands.slice(-3).map(row => row.action), ["claim","button","yield"])
  assert.equal(commands.at(-2).attachment, examples.status.attachment)
  assert.equal(commands.at(-1).lease, "owner")
})

test("readiness follows the selected interfaces, including a card-only key", async t => {
  const status = {...examples.status, ready: true, interfaces: ["reader"], reader: "card", hid: null}
  const key = await controller(t, () => ({result: status}))
  assert.equal((await key.ready({timeout: 1000})).reader, "card")
  Object.assign(status, {ready: false, interfaces: [], reader: null})
  await assert.rejects(key.ready({timeout: 1000}), {code: "unsupported"})
})

test("the launcher receives the requested device timeout in seconds", {skip: process.platform === "win32"}, async t => {
  const dir = await mkdtemp("/tmp/rs-key-launcher-")
  t.after(() => rm(dir, {recursive:true, force:true}))
  const exe = dir + "/launcher"
  await writeFile(exe, `#!/bin/sh
printf '{"args":"%s"}\\n' "$*"
`, {mode:0o700})
  const result = await Emulator.doctor({launcher:exe, backend:"picoem", timeoutSeconds:320})
  assert.match(result.args, /--timeout 320\b/)
  await assert.rejects(Emulator.doctor({launcher:exe, timeoutSeconds:0}), /timeoutSeconds/)
})
