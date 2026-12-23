// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

import { test, expect } from "@rs-key/sdk/playwright"

const uv = process.env.RSK_UV === "1"
test.use({ keyOptions: uv ? { profile: "screen.toml", trace: "on" } : { trace: "on" } })

async function account(page) {
  return page.evaluate(async () => {
    const reply = await fetch("/status", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
    })
    if (!reply.ok) throw new Error("Cannot read account state")
    return reply.json()
  })
}

async function answerButton(key, decline) {
  if (!decline) {
    await key.presence().touch({ timeout: 15_000 })
    return
  }
  await key.expectEvent("denied", signal => key.presence().deny({ signal }),
    { timeout: 15_000 })
}

async function answerScreen(key, result, decline) {
  const seen = new Set()
  for (let i = 0; i < 6; i++) {
    let prompt
    await expect.poll(async () => {
      prompt = await key.prompt()
      if (prompt && !seen.has(prompt.request)) return true
      return /Registered|Signature verified|failed/.test(await result.innerText())
    }, { timeout: 20_000 }).toBe(true)
    if (!prompt || seen.has(prompt.request)) break
    seen.add(prompt.request)
    const { kind, purpose, actions, request, session, attachment } = prompt
    const address = { request, session, attachment }
    const pin = kind === "pin" && purpose === "fido"
    const confirm = kind === "confirmation" && ["save", "hold"].includes(purpose)
    if (!pin && !confirm) throw new Error("Unexpected display prompt")
    const action = pin ? (decline ? "deny" : "enter-pin") : "approve"
    expect(actions).toContain(action)
    const fields = action === "enter-pin" ? { ...address, pin: "481930" } : address
    await key.control(k => k.request(action, fields))
    if (action === "deny") return
  }
  if (decline) throw new Error("No FIDO PIN prompt to decline")
}

test("Alice can decline and retry", async ({ page, securityKey: key }) => {
  if (uv) await key.pin("unlock").enter("681902", { timeout: 30_000 })
  const attached = await key.ready({ timeout: 30_000 })
  expect(attached.hid).toBeTruthy()
  await page.goto("/")
  const result = page.locator("#result")
  const click = name => page.getByRole("button", { name, exact: true }).click()
  let assertions = 0
  page.on("request", r => {
    if (r.method() === "POST" && new URL(r.url()).pathname === "/asserted") assertions++
  })
  await click("Reset")
  await expect(page.locator("#state")).toContainText("no key")

  for (const phase of ["register", "decline", "login"]) {
    await test.step(phase, async () => {
      await key.step()
      await click(phase === "register" ? "Register" : "Sign in")
      const decline = phase === "decline"
      if (uv) await answerScreen(key, result, decline)
      else await answerButton(key, decline)
      if (decline) {
        // A browser can keep searching for a second authenticator after refusal.
        await page.locator("#cancel").evaluate(b => { if (!b.hidden) b.click() })
        await expect(result).toContainText("failed")
        await expect.poll(async () => (await key.status()).request).toBeNull()
      } else {
        const label = phase === "register" ? "Registered" : "Signature verified"
        await expect(result).toContainText(label + " · UP true")
        if (uv) await expect(result).toContainText("UV true")
      }
      const signedIn = phase === "login"
      expect(await account(page)).toEqual({ registered: true, signedIn })
      expect(assertions).toBe(signedIn ? 1 : 0)
    })
  }
})
