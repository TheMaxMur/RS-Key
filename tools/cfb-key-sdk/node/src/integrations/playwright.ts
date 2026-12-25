// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 cfb-Key contributors

import { test as base, type TestType, type PlaywrightTestArgs, type PlaywrightTestOptions,
         type PlaywrightWorkerArgs, type PlaywrightWorkerOptions } from "@playwright/test"
import { rmdir, unlink } from "node:fs/promises"
import { join, resolve } from "node:path"
import { Emulator, type Device, type EmulatorOptions } from "../index.js"

type Fixtures = {
  securityKey: Device
  keyOptions: EmulatorOptions & {trace?: "off" | "on" | "retain-on-failure" | "on-first-retry"}
  keySocket: string | undefined
}

async function finishRecording(report: Pick<import("@playwright/test").TestInfo, "attach">,
                               root: string, path: string, session: string | undefined, discard: boolean) {
  if (discard) {
    if (!session || resolve(root, session) !== resolve(path) || !/^[0-9a-f]{32}$/.test(session))
      throw new Error("Unexpected recording path")
    for (const file of ["trace.zip", "index.html", "report.json"]) await unlink(join(path, file))
    await rmdir(path)
    return
  }
  await report.attach("cfb-key-report", {path: join(path, "index.html"), contentType: "text/html"})
  await report.attach("cfb-key-trace", {path: join(path, "trace.zip"), contentType: "application/zip"})
}

export const test: TestType<PlaywrightTestArgs & PlaywrightTestOptions & Fixtures,
                            PlaywrightWorkerArgs & PlaywrightWorkerOptions> = base.extend<Fixtures>({
  keyOptions: [{}, {option: true}],
  keySocket: [undefined, {option: true}],
  securityKey: async ({keyOptions, keySocket}, use, info) => {
    const {trace = "off", ...options} = keyOptions
    if (keySocket && (trace !== "off" || Object.keys(options).length))
      throw new Error("An attached key keeps its owner's configuration")
    const enabled = trace === "on-first-retry" ? info.retry === 1 : trace !== "off"
    const record = enabled ? info.outputPath("cfb-key") : options.record
    const owner = keySocket ? await Emulator.attach(keySocket) : await Emulator.start({...options, record})
    let session: string | undefined
    let completed = false
    const attempt = {testId: info.testId, worker: info.workerIndex, attempt: info.retry + 1}
    let firstEvent: number | undefined
    try {
      await base.step("Attach virtual USB key", async step => {
        const start = await owner.device.status()
        session = start.session
        firstEvent = start.seq
        if (enabled) await owner.device.request("step", {attempt: attempt.attempt})
        const usb = {...attempt, backend: start.backend, session,
                     transport: start.transport, firstEvent, attachment: start.attachment}
        const report = typeof step?.attach === "function" ? step : info
        await report.attach("cfb-key-usb", {body: Buffer.from(JSON.stringify(usb)), contentType: "application/json"})
      })
      await use(owner.device)
      completed = true
    } finally {
      await base.step("Detach virtual USB key", async step => {
        const report = typeof step?.attach === "function" ? step : info
        let closed = false
        try {
          try {
            if (session) {
              let lastEvent: number | null = null
              try {
                const last = await owner.device.status()
                if (last.session !== session || firstEvent === undefined || last.seq < firstEvent)
                  throw new Error("Key changed during the test")
                lastEvent = last.seq
              } finally {
                const interval = {...attempt, session, firstEvent, lastEvent}
                try {
                  await report.attach("cfb-key-interval", {
                    body: Buffer.from(JSON.stringify(interval)), contentType: "application/json"
                  })
                } catch (error) {
                  info.annotations.push({type: "cfb-key-export-error", description: String(error)})
                }
              }
            }
          } finally {
            await owner.close()
          }
          closed = true
        } finally {
          if (record && owner.recording && !keySocket) {
            const expected = info.status === info.expectedStatus || info.status === "skipped"
            const discard = trace === "retain-on-failure" && completed && closed && expected
            try {
              await finishRecording(report, record, owner.recording, session, discard)
            } catch (error) {
              info.annotations.push({type: "cfb-key-export-error", description: String(error)})
            }
          }
        }
      })
    }
  }
})

export { expect } from "@playwright/test"
