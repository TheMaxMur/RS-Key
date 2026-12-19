// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { test as base, type TestType, type PlaywrightTestArgs, type PlaywrightTestOptions,
         type PlaywrightWorkerArgs, type PlaywrightWorkerOptions } from "@playwright/test"
import { rm } from "node:fs/promises"
import { Environment, type Device, type Settings } from "./index.js"

type Fixtures = {
  securityKey: Device
  keyOptions: Settings
}

export const test: TestType<PlaywrightTestArgs & PlaywrightTestOptions & Fixtures,
                            PlaywrightWorkerArgs & PlaywrightWorkerOptions> = base.extend<Fixtures>({
  keyOptions: [{manual: true}, {option: true}],
  securityKey: async ({keyOptions}, use, info) => {
    const env = new Environment()
    const trace = keyOptions.trace
    const settings = trace && trace !== "off" ? {
      ...keyOptions, trace: "on" as const, artifacts: info.outputPath("lab")
    } : keyOptions
    try {
      const key = await base.step("Attach virtual USB key", async step => {
        const key = await env.addKey("securityKey", settings, {timeout: info.timeout || 180000})
        const start = await key.status()
        const usb = {worker: info.workerIndex, attempt: info.retry, backend: start.backend,
                     transport: start.transport, firstEvent: start.seq, attachment: start.attachment}
        const report = typeof step?.attach === "function" ? step : info
        await report.attach("rs-key-lab-usb", {body: Buffer.from(JSON.stringify(usb)), contentType: "application/json"})
        return key
      })
      await use(key)
    } finally {
      const path = env.tracePath("securityKey")
      await base.step("Detach virtual USB key", async step => {
        await env.close()
        if (path && (trace === "on" || info.status !== info.expectedStatus)) {
          const report = typeof step?.attach === "function" ? step : info
          await report.attach("rs-key-lab-trace", {path, contentType: "application/zip"})
        } else if (path) {
          await rm(path)
          await rm(path.replace(/zip$/, "html"))
        }
      })
    }
  }
})

export { expect } from "@playwright/test"
