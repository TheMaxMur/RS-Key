<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Create a device profile

Give a fresh key a known test PIN, choose which USB interfaces appear,
or start with a particular firmware build. A **profile** is a TOML file
that describes the starting point. Each key gets its own credentials
and counters. To repeat a test with an **already registered** passkey,
use a [snapshot](snapshots.md).

## Pick an example

Choose a filename to jump to its TOML block. Copy the block into a
plain text file with that name, then run the commands in the same
directory. All values here are public test data.

| File | What you can test |
| --- | --- |
| [pin.toml](#give-alice-a-test-pin) | A FIDO Client PIN, minimum length and mandatory verification |
| [shared.toml](#reuse-a-profile-with-different-values) | The same policy with a different PIN per test |
| [usb.toml](reference/profile.md#expose-only-fido) | FIDO HID alone with a 15-second presence timeout |
| [apps.toml](reference/profile.md#provision-several-applets-together) | Card credentials, HOTP, application selection and the LED |
| [screen.toml](verification.md#verify-on-the-display) | Unlock the screen and verify a sign-in with different PINs |
| [strict.toml](builds.md#try-a-feature-on-both-backends) | Build a feature for Native and Picoem |

A file containing only `version = 1` gives you the factory settings
for the selected build. Choose Native or Picoem, the USB connection,
automatic answers and recording options when you start the key.

## Give Alice a test PIN

Use the editor or save the following as `pin.toml`.
Both routes produce the same settings.

```toml
version = 1

[fido]
pin = "04829071"
min_pin_length = 6
always_uv = true
```

Keep the quotes. The leading zero belongs to the PIN. This key starts
with an eight-digit Client PIN and a minimum length of six. With
`always_uv` set, the key requires verification even if a site would
accept a touch alone.

### In the desktop

1. Choose **New key → Create profile**. Keep the
   [button board and default USB interfaces](../images/emulator/builder.png).
2. In **PINs & secrets**, enable **FIDO Client PIN**. Leave **From file**
   clear and type `04829071`. The editor masks the digits on screen
   and writes them as text in the file.
3. Scroll inside the credentials list. Check **Minimum PIN length**,
   set it to **6** and check **Always require user verification**.
   These settings appear once you enable the Client PIN.
4. Enter `pin.toml` under **Save as** and choose **Save and select**.
   Use a new filename in an existing directory. If you saved the TOML
   block above, select that file with **Browse** instead.

[![PINs and secrets scrolled to show a masked FIDO PIN, minimum length 6, Always require user verification and the filename pin.toml](../images/emulator/pin-fields.png)](../images/emulator/pin-fields.png)

Choose **Preview profile**. The line under the buttons is a quick
way to catch a mistake. **USB fido, ccid, otp** lists the interfaces
and **Setup fido** identifies the settings the owner will apply.

[![New key with pin.toml selected, button board and all three interfaces. Setup fido identifies the one configured applet](../images/emulator/pin-preview.png)](../images/emulator/pin-preview.png)

Give the temporary key the name `trial` and choose **Start key**.
Leave **Keep in library after stopping** clear for this exercise.
If you plan to sign in again tomorrow, [save the device](library.md)
when you create it.

### In a terminal

If you started `trial` in the desktop, skip the start command. To
start it from the file instead, run these two commands.

```sh
cfbk-emu profile validate pin.toml
cfbk-emu start --name trial --profile pin.toml
```

Validation should return `{"valid":true}`. Starting the key also runs
the selected device code, sets the PIN and checks the configuration.
Run `cfbk-emu status trial`. On this fresh key, `build.configured`
contains `"fido"`. Check [GetInfo](integrations.md#read-fido-capabilities)
for the current PIN policy or [sign in with UV](verification.md).
Stop the temporary key with `cfbk-emu stop trial` when you finish.

To repeat on Picoem, use the same file with
`cfbk-emu start --name trial --backend picoem --profile pin.toml`.
This gives you a new key. Register a passkey on it before signing in.

## Keep a template in the library

If you use the same profile repeatedly, import it once. These commands
use two unused names, `login` for the template and `alice` for the
device. Quote `'@login'` in PowerShell.

```sh
cfbk-emu profile import pin.toml login
cfbk-emu profile list
cfbk-emu profile show login
cfbk-emu create alice --profile '@login'
cfbk-emu start alice
```

[![Import a file into the library, create Alice from that copy and reopen the saved key from its own store](../images/emulator/profile-life.svg)](../images/emulator/profile-life.svg)

| Object | What changes it |
| --- | --- |
| `pin.toml` | Edit the original in a text editor. In the desktop, **Edit a copy** saves your changes under a new name |
| `@login` | Import stores an independent copy, including inline values. `profile show login` prints the library metadata. Use **Preview profile** to inspect the setup |
| `alice` | The device retains changes such as a new PIN, registered passkeys and consumed retries. Starting it again reads its store |

To see this separation, stop Alice, remove just the example template,
then reopen Alice.

```sh
cfbk-emu stop alice
cfbk-emu profile delete login --yes
cfbk-emu start alice
```

After reopening, `build.configured` can be empty because this start
applied no new settings. On the key above, GetInfo still reported
`clientPin=true`, `alwaysUv=true` and `minPinLength=6`. Stop Alice
with `cfbk-emu stop alice`. To try an edited profile, create another
key with a new name.

## Reuse a profile with different values

For a shared test suite, keep the same PIN policy and give each runner
its own value. In **PINs & secrets**, check **From file** and enter
`alice_pin`. That is the **entry name**. The path goes in **Secrets**
back in the New key form.

[![From file is checked next to FIDO Client PIN. The field contains the reference alice_pin and the same two policy settings](../images/emulator/pin-ref.png)](../images/emulator/pin-ref.png)

Save the following as `shared.toml`. The PIN reference goes in the same
field as the inline value.

```toml
version = 1

[fido]
pin = { secret = "alice_pin" }
min_pin_length = 6
always_uv = true
```

Create a separate `secrets.toml` with this top-level entry.

```toml
alice_pin = "04829071"
```

On Linux and macOS, use a regular file owned by your account and run
`chmod 600 secrets.toml`. On Windows, keep it in a private directory.
Pass both files when creating the key.

```sh
cfbk-emu profile validate shared.toml
cfbk-emu start --name trial --profile shared.toml --secrets secrets.toml
cfbk-emu stop trial
```

Validation checks the reference name. The owner looks up its value
when creating the device. If validation passes and startup says
`missing or invalid fido.pin`, check the file path, spelling of
`alice_pin` and the quotes around the value.

## Fix a field before starting

[![Saving a profile with wrong in the Chip ID field reports that identity.chip_id needs 16 hex digits](../images/emulator/bad-profile.png)](../images/emulator/bad-profile.png)

Here **Save and select** rejected `wrong` in **Chip ID**. Clear it to
use the backend default or enter exactly 16 hexadecimal digits, such
as `0102030405060708`. See [field constraints and startup errors](reference/profile.md#distinguish-parse-errors-from-startup-errors)
for the checks that need a selected backend.
