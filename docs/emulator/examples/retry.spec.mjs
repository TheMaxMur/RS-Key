// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { test } from "@rs-key/sdk/playwright"

test.use({ keyOptions: { exportOnly: true, trace: "on" } })

test("two attempts", async ({ securityKey }, info) => {
  await securityKey.step()
  if (info.retry === 0) throw new Error("Deliberate retry fixture")
})
