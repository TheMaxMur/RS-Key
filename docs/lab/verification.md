<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Test presence and verification

For a FIDO application, decide what the test must prove before choosing
the input method. A touch, a PIN and a valid signature answer different
questions.

| Requirement | Client asks for | Evidence to keep |
|---|---|---|
| Possession of this credential | An assertion for a fresh challenge | Signature verified with the registered public key and expected RP ID hash |
| User presence (UP) | A touch or confirmation | UP flag in authenticator data |
| User verification (UV) | A verified operation | UV flag plus the verified result |
| A specific verification method | Client PIN or built-in UV | Client API path used and observed prompts, in addition to the UV flag |

## Understand the three PIN prompts

- **Device PIN** locks the local menus. Unlocking a display does not grant
  the client a FIDO authorization.
- **Client PIN** uses a value supplied to the FIDO client. In a test the
  client needs its own private input. Lab does not forward the preparation
  secrets file to your process.
- **Built-in UV** on a display key uses the configured FIDO PIN on the
  device keypad. The controller can supply touches. Your application uses
  the built-in verification API without receiving the PIN.

In the [sample client](project.md), `get_uv_token` requests built-in
verification. A client using `get_pin_token` takes the client PIN path.
Checking only the UV bit cannot distinguish them.

## Test a configured key

Start with [the PIN profile](profiles.md). To check both the configuration
and the client path, create a test in your own project that performs the
following steps on the **same disposable key**.

1. Read GetInfo. Expect `clientPin` true. If you request an explicit
   policy, compare `alwaysUv` or the reported minimum PIN length as well.
2. Ask the client for a verified registration and assertion using your
   test input. Verify the signed assertion and require UP and UV.
3. Restore a fresh copy for a negative test. With one deliberately wrong
   test value, expect the client to report a PIN error and no successful
   assertion. Record the error class only. Never log the input.
4. For built-in UV repeat with [the window](sign-in.md) or
   [the pytest controller](sign-in-cli.md#run-the-same-screen-flow-in-pytest).
   Decline the access request once. The operation must fail.

If a prompt disappears or the transport fails, stop and inspect the
result before trying a new operation. Automatic retries can consume
attempts or answer a different request.

## Browser tests

The Python example speaks CTAP directly. A browser also makes origin,
RP and user interaction decisions. In a WebAuthn test record the exact
`userVerification` preference, whether a PIN was already configured,
where the input was requested and what the relying party verified.

| Browser request | What to assert |
|---|---|
| `discouraged` | Record UP and UV and any policy that forced verification |
| `preferred` | Check the actual outcome. The preference alone does not require UV |
| `required` | Reject success without verified UV. Exercise denial and an unavailable verification method |

A rendered prompt alone does not prove which method succeeded. Keep
the browser's observations separate from the direct CTAP result.
See [diagnosing missing UV](uv-help.md).
