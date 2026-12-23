<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Playwright with a USB key

Install [the SDK tarball](node.md) and `npm install -D @playwright/test`
in your Node project. Use a compatible local browser. Run the
[sample server](../first-key.md) and Playwright in the same OS as the
attached key. Close other authenticators. Use one worker and one tab.
The sample server keeps only one account.

Use the default Native button for this example. The assertion waits
for a `denied` event from the owner. A Picoem button offers `touch` alone.
To test [client cancellation](../backends.md#check-a-button-build-before-testing-refusal)
on a manual Picoem image, replace the `expectEvent("denied", ...)`
call with `await securityKey.presence().wait({timeout: 15000})`.
Keep the page cancellation and signed-out checks. Before the next
sign-in, wait for the owner to release the request with
`await expect.poll(async () => (await securityKey.status()).request).toBeNull()`.
A test that requires an explicit refusal should keep its original assertion
and run on a key that advertises `deny`.

Save as `site.spec.mjs`. The integration supplies the regular `page`
and the owner-backed `securityKey`. No browser virtual authenticator is
added. The browser has to discover an actual HID interface.

```js
import { test } from "@rs-key/sdk/playwright"
import { expect } from "@playwright/test"

test.use({ keyOptions: { trace: "on" } })

test("Alice can decline and retry", async ({ page, securityKey }) => {
  await page.goto("http://localhost:8765")
  const state = page.locator("#state")
  const result = page.locator("#result")
  const click = name => page.getByRole("button", { name, exact: true }).click()
  await click("Reset")
  await click("Register")
  await securityKey.presence().touch({ timeout: 15000 })
  await expect(state).toContainText("registered")
  await click("Sign in")
  await securityKey.expectEvent("denied", () =>
    securityKey.presence().deny({ timeout: 15000 }), { timeout: 17000 })
  await page.locator("#cancel").evaluate(button => button.click())
  await expect(result).toContainText("failed")
  await expect(state).toContainText("signed out")
  await click("Sign in")
  await securityKey.presence().touch({ timeout: 15000 })
  await expect(result).toContainText("Signature verified")
  await expect(state).toContainText("signed in")
})
```

Run `npx playwright test site.spec.mjs --workers=1`. The fixture records
the session and step interval. The test checks the owner's denial before
cancelling any remaining browser request. Some browsers keep waiting
after the key declines. Calling the page's cancel button ends that wait.
The final signature check happens on the local server.

[![Playwright sign-in run with the USB, interval, report and trace attachments from the same attempt](../../images/emulator/pw-site.png)](../../images/emulator/pw-site.png)

In this local HTML report, open **Attachments** under the passing
test. Match the attempt to its [event interval](../ci/reports.md)
before reading the trace. The separate flaky test demonstrates retries.

## Require user verification

Restart the server with `python site.py --uv`. Save
[screen.toml](../verification.md#verify-on-the-display) beside your
Playwright config. Use this separate `uv.spec.mjs` with a single
Native display key. Allow time for provisioning, unlocking and holds.

```js
import { test } from "@rs-key/sdk/playwright"
import { expect } from "@playwright/test"

test.use({keyOptions: {profile:"screen.toml", trace:"on"}})
test("Require UV", async ({ page, securityKey: key }) => {
  await key.pin("unlock").enter("681902")
  await page.goto("http://localhost:8765")
  const click = name => page.getByRole("button",{name,exact:true}).click()
  const result = page.locator("#result")
  await click("Reset")
  for (const step of ["register", "deny", "login"]) {
    await click(step === "register" ? "Register" : "Sign in")
    const seen = new Set()
    await expect.poll(async () => {
      const p = await key.prompt()
      if (p && !seen.has(p.request)) {
        seen.add(p.request)
        console.log(step, p.kind, p.purpose)
        if (p.kind === "confirmation" && ["save","hold"].includes(p.purpose)) {
          await key.confirmation(p.purpose).approve()
        } else if (p.kind === "pin" && p.purpose === "fido") {
          if (step === "deny") {
            await key.pin("fido").deny()
            await page.locator("#cancel").evaluate(b => b.click())
          } else await key.pin("fido").enter("481930")
        } else throw Error("Unexpected prompt")
      }
      return result.innerText()
    }, {timeout:30000}).toContain(step === "deny" ? "failed" : "UV true")
    await expect(page.locator("#state")).toContainText(step === "login" ? "signed in" : "signed out")
  }
  await expect(result).toContainText("Signature verified")
})
```

Run `npx playwright test uv.spec.mjs --workers=1 --timeout=120000`.
These values belong to the example profile. Never log the prompt answer.
Check for **UV true**, a signed-out state after refusal and successful
verification after retry. An unexpected prompt should fail the test.
Different browsers may present their own PIN UI. [See the measured setup](../compatibility.md).

To borrow a key use `test.use({keySocket: controlPath})` alone.
`keyOptions` configures an owned instance. Mixing a socket with launch
or recording options is rejected. [Review the attachments](../ci/reports.md).
