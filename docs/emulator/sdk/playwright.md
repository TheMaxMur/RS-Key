<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Playwright with a USB key

This test registers Alice, refuses her first sign-in and lets her try
again. It checks the account on the server after each action. A browser
error alone cannot tell you whether the server created a session.

The `page` fixture drives the site. `securityKey` controls the emulated
device. WebAuthn goes through the browser's USB stack. Run the browser,
the local server and the attached key in the same OS. Leave other
authenticators disconnected. For a worker without USB access, try the
[reporting exercise](../ci/reports.md#compare-a-failure-and-retry) first.

## Set up the project

Start with [the SDK tarball installed](node.md#install-in-another-project)
and `cfbk-emu` on PATH. Use a Python environment with `python` available
to the server. In a fresh Node project run the following commands.

```sh
npm install --save-dev @playwright/test
python -m pip install 'fido2>=2,<3'
npx playwright install chromium
```

If you already have a compatible Chrome installation you can skip the
browser download and set `CFBK_CHROME` to its absolute executable path.
The local macOS runs here used Chrome with MacUSBIP.

Save the two files from the [sample site](../first-key.md#start-the-sample-site)
and the two blocks below in your project root. Add the
[display profile](../verification.md#verify-on-the-display) for the second run.

```text
my-project/
├── package.json
├── site.py
├── site.html
├── key.config.mjs
├── login.spec.mjs
└── screen.toml        (display only)
```

Leave port 8765 free. The config starts a fresh server at
`http://localhost:8765` and refuses to reuse another process there.
The sample holds one account and one challenge at a time, so the config
uses one worker, one page and zero runner retries.

<details id="key-config-mjs">
<summary><code>key.config.mjs</code> — start the site and collect HTML and JSON reports</summary>

```js
import { defineConfig } from "@playwright/test"

const uv = process.env.CFBK_UV === "1"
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
    launchOptions: { executablePath: process.env.CFBK_CHROME },
  },
})
```

</details>

<details id="login-spec-mjs">
<summary><code>login.spec.mjs</code> — register, refuse one sign-in and verify the next one</summary>

```js
import { test, expect } from "@cfb-key/sdk/playwright"

const uv = process.env.CFBK_UV === "1"
test.use({
  keyOptions: uv ? { profile: "screen.toml", trace: "on" } : { trace: "on" },
})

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
```

</details>

## Run the button test

```sh
npx playwright test --config=key.config.mjs
npx playwright show-report runs/button/html
```

Expect `1 passed`. Open **Alice can decline and retry** and expand the
three test steps. Each starts with `key.step()` so you can also find the
boundary in the [device recording](../recordings.md).

| Step | What the test does | Evidence |
| --- | --- | --- |
| `register` | Clicks Register and confirms presence | The server stores a credential. Alice is signed out and the page shows `UP true` |
| `decline` | Refuses the request on the key, then cancels any remaining browser wait | No POST to `/asserted`, registration still present and `signedIn` false on the server |
| `login` | Starts a new sign-in and confirms it | Exactly one POST to `/asserted`. The server verifies the signature and sets `signedIn` true |

The test imports both fixtures and assertions from the SDK integration.
Use that `test` object in your own spec. Request `securityKey` in the
test arguments to activate the fixture. The default here is a manual
Native button with recording enabled.

In `answerButton`, `expectEvent` starts listening before `deny` runs.
Passing the signal to the action lets it share the wait's deadline.

Some browsers keep looking for another authenticator after a refusal.
The test waits for the owner's `denied` event first. It then uses the
site's **Cancel** button if needed, waits for the request to clear and
checks the account. This avoids counting a browser cancellation alone
as a refusal from the device.

A [Picoem button](../backends.md#check-a-button-build-before-testing-refusal)
with just `touch` cannot produce that explicit refusal. To test browser
cancellation on such a key, wait for `await key.presence().wait({ timeout: 15_000 })`
and cancel on the page. Keep that case separate from the test for `deny`.

## Require user verification

Stop the report viewer with Ctrl+C. Save [screen.toml](../verification.md#verify-on-the-display)
next to the spec.
Select the display for both the server and the key.

**Linux and macOS**

```sh
CFBK_UV=1 npx playwright test --config=key.config.mjs
```

**Windows PowerShell**

```powershell
$env:CFBK_UV = "1"
try { npx playwright test --config=key.config.mjs }
finally { Remove-Item Env:CFBK_UV }
```

The config runs `python site.py --uv`. The site requests required
verification for registration and login. The test unlocks the screen
once with `key.pin("unlock")`. The later `fido` prompt verifies the
user for the current ceremony. The two PINs come from the disposable
[display profile](../verification.md#verify-on-the-display).

The `answerScreen` helper in [login.spec.mjs](#login-spec-mjs)
polls for a new prompt or a page result. Only the read is retried. It checks the actions on the prompt, answers once with the
observed session, attachment and request ID, and fails on an unfamiliar
prompt. A refusal here targets the FIDO PIN prompt. It does not submit
an incorrect PIN.

Open `npx playwright show-report runs/display/html`. Check **UP true**
and **UV true** on both successful operations in the test assertions.
In the local run the trace recorded `input` with `action=deny` on the
first login. The next assertion reached `Fido2Server.authenticate_complete`
and the server returned the verified flags.

[![Passing display test with register, decline and login steps above the four key attachments](../../images/emulator/pw-site.png)](../../images/emulator/pw-site.png)

Expand **Attachments**. `cfb-key-usb` identifies the key at startup.
`cfb-key-interval` bounds this attempt. Open `cfb-key-report` to read the
timeline and `cfb-key-trace` for its archive. The [report reader](../ci/reports.md)
can check the same data against `runs/display/results.json`.
Keep a copy of the run directory before rerunning the same mode.
Playwright can replace the output on its next invocation.

## Borrow a running key

Set `KEY_SOCKET` to the absolute `control` path from `cfbk-emu status NAME`.
Save this as `borrow.spec.mjs` in the example project. It uses no browser
or server and works with an export-only owner.

```js
import { test, expect } from "@cfb-key/sdk/playwright"

const keySocket = process.env.KEY_SOCKET
if (!keySocket) throw new Error("Set KEY_SOCKET to the control path")
test.use({ keySocket })

test("mark the borrowed session", async ({ securityKey }) => {
  const before = await securityKey.status()
  await securityKey.step()
  const after = await securityKey.status()
  expect(after.session).toBe(before.session)
  expect(after.seq).toBeGreaterThan(before.seq)
})
```

Run `npx playwright test borrow.spec.mjs --workers=1` without the login
config. The owner remains available after the fixture disconnects.
Pass `keySocket` alone. The fixture rejects a borrowed socket combined
with launch options or automatic tracing. The owner controls recording.

## Where to look when a step fails

| Symptom | First check |
| --- | --- |
| The server never becomes ready | Run `python site.py` in the same environment, check port 8765 and stop the manual process before retrying |
| The key is ready but the page keeps waiting | Check the selected browser and host HID access. A platform dialog may still be waiting for input. Inspect [the measured environments](../compatibility.md) |
| The refusal times out | Check which prompt the key offered and whether it advertises `deny`. Look for an outstanding request before starting another sign-in |
| The final click succeeds but login fails | Inspect the POST to `/asserted`, the server response and the corresponding [GetAssertion reply](../reference/events.md#read-a-sign-in) |
| A later runner retry passes | Inspect [both attempts](../ci/reports.md#compare-a-failure-and-retry) before diagnosing the first failure |
