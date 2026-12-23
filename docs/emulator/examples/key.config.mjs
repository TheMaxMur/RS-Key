// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { defineConfig } from "@playwright/test"

const uv = process.env.RSK_UV === "1"
const run = uv ? "display" : "button"
const url = "http://localhost:8765"

export default defineConfig({
  testMatch: "login.spec.mjs",
  workers: 1,
  retries: 0,
  timeout: 120_000,
  outputDir: `runs/${run}/results`,
  reporter: [
    ["list"],
    ["html", { outputFolder: `runs/${run}/html`, open: "never" }],
    ["json", { outputFile: `runs/${run}/results.json` }],
  ],
  webServer: {
    command: uv ? "python site.py --uv" : "python site.py",
    url,
    reuseExistingServer: false,
  },
  use: {
    baseURL: url,
    browserName: "chromium",
    launchOptions: { executablePath: process.env.RSK_CHROME },
  },
})
