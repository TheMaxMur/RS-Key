// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

import assert from "node:assert/strict"
import {readFile, stat} from "node:fs/promises"
import {setTimeout as sleep} from "node:timers/promises"
import {join} from "node:path"
import {Emulator, Library} from "@cfb-key/sdk"

const contract = JSON.parse(await readFile(new URL("library.json", import.meta.url), "utf8"))
assert.ok(contract.variants.length)

async function controls(key, observer) {
  let seq
  const event = await key.expectEvent("step", async () => { seq = await observer.step() })
  assert.equal(event.step, seq)
  await assert.rejects(key.expectEvent("step", async () => {
    await observer.step()
    await sleep(contract.deadline_ms * 2)
  }, {timeout: contract.deadline_ms}), {name: "TimeoutError"})
  if (process.env.CI) {
    await assert.rejects(key.pause(), {code: "unsupported"})
    return
  }
  for (const cancel of [false, true]) {
    const stop = new AbortController()
    let paused
    await observer.expectEvent("pause", () => {
      paused = key.pause({timeout: 15000, signal: stop.signal})
    })
    if (cancel) {
      stop.abort()
      await assert.rejects(paused, {name: "AbortError"})
    } else {
      await observer.resume()
      await paused
    }
    assert.equal((await observer.status()).paused, false)
  }
}

for (const {backend, board, panel} of contract.variants) {
  const library = await Library.temporary()
  try {
    const base = await library.create("source", {backend, board})
    assert.equal((await library.get("source")).id, base.id)
    const snap = await base.snapshot("registered")
    await snap.describe("prepared for test")
    assert.equal((await library.snapshot(snap.id)).info.description, "prepared for test")
    await base.delete(true)
    assert.deepEqual(await library.list(), [])
    const saved = await snap.create("persistent")
    const owner = await saved.start({exportOnly: true})
    const device = owner.device
    let session
    try {
      const row = await owner.device.status()
      session = row.session
      assert.equal(row.device_id, saved.id)
      assert.equal(row.interrupted, false)
      assert.equal(row.touch_pending, false)
      assert.equal(row.fault, false)
      assert.equal(row.backend, backend)
      assert.equal(row.panel, panel)
      if (panel) {
        await device.selection("onboarding").wait()
        assert.equal((await device.frame()).length, contract.frame_bytes)
      }
      const observer = await Emulator.attach({name: "persistent", home: library.options.home})
      try {
        assert.equal((await observer.device.status()).session, session)
        await controls(owner.device, observer.device)
        const folder = await owner.device.startRecording(join(library.options.home, "reports"))
        await assert.rejects(observer.device.stopRecording(), {code: contract.observer_stop_recording})
        assert.equal(await owner.device.stopRecording(), folder)
        assert.ok((await stat(join(folder, "report.json"))).isFile())
        await owner.device.control(async () => {
          assert.equal((await observer.device.status()).controller, "node")
          await assert.rejects(observer.device.control(async () => {}), {code: contract.second_controller})
        })
        await assert.rejects(owner.device.control(() => observer.device.takeControl()),
          {code: contract.revoked_controller})
        assert.equal((await observer.device.status()).controller, null)
      } finally { await observer.close() }
      assert.equal((await owner.device.status()).session, session)
    } finally { await owner.close() }
    await assert.rejects(device.status(), error => contract.owner_closed.includes(error.code))
    await assert.rejects(library.create("wrong", {snapshot:"registered", features:["strict-up"]}))
    assert.ok((await saved.restore("registered", true)).backup.name)
    const file = join(library.options.home, "key.cfbk")
    await snap.export(file)
    await library.importState(file, "copy")
    await snap.delete(true)
    const copy = await (await library.snapshot("copy")).fork({exportOnly: true})
    try {
      assert.notEqual((await copy.device.status()).session, session)
    } finally { await copy.close() }
    console.log("node", backend, board, "ok")
  } finally { await library.close() }
}
