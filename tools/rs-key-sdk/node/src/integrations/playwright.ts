// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { test as base, type TestType, type PlaywrightTestArgs, type PlaywrightTestOptions,
         type PlaywrightWorkerArgs, type PlaywrightWorkerOptions } from "@playwright/test"
import { rmdir, unlink } from "node:fs/promises"
import { join, resolve } from "node:path"
import { Emulator, type Device, type EmulatorOptions } from "../index.js"

type Fixtures = {
  securityKey: Device
  keyOptions: EmulatorOptions & {trace?: "off" | "on" | "retain-on-failure"}
  keySocket: string | undefined
}

export const test: TestType<PlaywrightTestArgs & PlaywrightTestOptions & Fixtures,
                            PlaywrightWorkerArgs & PlaywrightWorkerOptions> = base.extend<Fixtures>({
  keyOptions: [{}, {option: true}],
  keySocket: [undefined, {option: true}],
  securityKey: async ({keyOptions, keySocket}, use, info) => {
    const {trace = "off", ...options} = keyOptions
    if (keySocket && (trace !== "off" || Object.keys(options).length))
      throw new Error("An attached key keeps its owner's configuration")
    const record = trace !== "off" ? info.outputPath("rs-key") : options.record
    const owner = keySocket ? await Emulator.attach(keySocket) : await Emulator.start({...options, record})
    let session: string | undefined
    let completed = false
    try {
      await base.step("Attach virtual USB key", async step => {
        const start = await owner.device.status()
        session = start.session
        const usb = {worker: info.workerIndex, attempt: info.retry, backend: start.backend, session,
                     transport: start.transport, firstEvent: start.seq, attachment: start.attachment}
        const report = typeof step?.attach === "function" ? step : info
        await report.attach("rs-key-usb", {body: Buffer.from(JSON.stringify(usb)), contentType: "application/json"})
      })
      await use(owner.device)
      completed = true
    } finally {
      await base.step("Detach virtual USB key", async step => {
        await owner.close()
        if (!record || !owner.recording || keySocket) return
        const path = owner.recording
        if (trace === "retain-on-failure" && completed && info.status === "passed") {
          if (!session || resolve(record, session) !== resolve(path) || !/^[0-9a-f]{32}$/.test(session))
            throw new Error("Unexpected recording path")
          for (const file of ["trace.zip", "index.html", "report.json"]) await unlink(join(path, file))
          await rmdir(path)
        } else {
          const report = typeof step?.attach === "function" ? step : info
          await report.attach("rs-key-report", {path: join(path, "index.html"), contentType: "text/html"})
          await report.attach("rs-key-trace", {path: join(path, "trace.zip"), contentType: "application/zip"})
        }
      })
    }
  }
})

export { expect } from "@playwright/test"
