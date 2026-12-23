<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Create a device profile

A profile initializes a fresh device. Put settings you want to share in
TOML. Keep the connection, automatic responses and recording choices
on the launch command. A minimal file contains only `version = 1`.

## Give Alice a test PIN

Choose **New key → Create profile**. Keep the default board and USB
interfaces. Under **PINs & secrets** enable FIDO Client PIN, enter the
disposable value below, choose the minimum length and Always UV where
offered. Save and select `pin.toml`. For exact policy fields use this file.

```toml
version = 1

[fido]
pin = "04829071"
min_pin_length = 6
always_uv = true
```

[![The profile editor with board and interface options for a new key](../images/emulator/builder.png)](../images/emulator/builder.png)

[![PIN fields and the choice of a test value or a reference to a file](../images/emulator/pin-fields.png)](../images/emulator/pin-fields.png)

Keep the quotes so the leading zero survives. Use **Preview profile** to
check the board and interfaces, then create a new device. The owner
applies settings, restarts the key and checks provisioning. To do the
same from the directory containing the file, run

```sh
rsk-emu profile validate pin.toml
rsk-emu profile import pin.toml login
rsk-emu profile list
rsk-emu profile show login
rsk-emu create alice --profile @login
rsk-emu start alice
rsk-emu stop alice
```

The library stores a copy including inline values. Editing the original
does not change `login` or `alice`. Choose **Edit a copy** and save under
a new name for the next key. `rsk-emu profile delete login --yes` removes
the template. The saved key keeps its PIN.

## Reuse a profile with different values

In `shared.toml` replace just the PIN line with
`pin = { secret = "alice_pin" }`. Choose **From file** in the editor for
the same reference. In a separate private `secrets.toml` put

```toml
alice_pin = "04829071"
```

On Unix use `chmod 600 secrets.toml`. On Windows keep the file in a
directory accessible only to your test user. Then run

```sh
rsk-emu profile validate shared.toml
rsk-emu start --name trial --profile shared.toml --secrets secrets.toml
rsk-emu stop trial
```

Validation checks the reference syntax. Only provisioning resolves it.
A missing entry fails creation. To check a field error, set
`timeout = 9` in a `[presence]` table. Expect
`presence.timeout must be 10 to 255 seconds`. Correct it and validate
again. Some malformed TOML produces only a generic field or type error.

[![The profile editor rejects the word wrong in the chip ID field](../images/emulator/bad-profile.png)](../images/emulator/bad-profile.png)

Here **Save and select** reports
`expected 16 hex digits for identity.chip_id`. Clear the field to let
the backend choose an ID, or use a value like `0102030405060708`.

See [every field](reference/profile.md) and [test wrong PINs](verification.md).
