<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Profile TOML reference

The launcher reads a versioned TOML document. All sections except the
top-level `version` are optional. An empty selection uses the standard
button board and its default firmware features.

```toml
version = 1

[build]
board = "default"
features = []
```

## Build and policy fields

| Key | Type and allowed values | If omitted |
|---|---|---|
| `version` | Integer `1` | Required |
| `build.board` | `"default"`, `"waveshare-rp2350-touch-lcd-2.8"` or `"waveshare-rp2350-touch-lcd-2.8-v2"` | `"default"` |
| `build.features` | Array of supported Cargo feature names | No extra features unless given on CLI |
| `fido.always_uv` | Boolean | Keep build's starting policy |
| `fido.min_pin_length` | Integer 4 through 63 | Keep device's minimum |

The launcher rejects unknown sections, unexpected keys, an unsupported
version and a non-table section. Feature names begin with a lowercase
ASCII letter and contain only lowercase letters, digits and hyphens.
Lab sorts and deduplicates them and checks support against the build.
Even `features = []` counts as an explicit selection. Use either that
field or `--features`. A nonempty feature list conflicts with supplied
binaries. See [effective builds](builds.md#inspect-the-actual-build).

## Private input fields

Each field below takes exactly `{ secret = "name" }`. The name is 1 to 64
ASCII letters, digits, underscores or hyphens. The private file maps each
name to a nonempty string at the top level. Use a regular file owned by
you, mode `0600`, outside the project. Symlinks and group or other
permissions are rejected.

| Field | Role | Constraint |
|---|---|---|
| `device.pin` | Lock for on-device menus | Display board, numeric keypad |
| `fido.pin` | FIDO Client PIN and built-in verification on display keys | Required when setting either FIDO policy. Use digits for panel input |
| `piv.pin` | PIV user PIN | Up to eight encoded bytes, subject to applet policy |
| `piv.puk` | PIV recovery value | Up to eight encoded bytes, subject to applet policy |
| `openpgp.user_pin` | OpenPGP user verification | Applet user policy |
| `openpgp.admin_pin` | OpenPGP management | Separate administrator policy |
| `oath.password` | Password for the OATH application | Separate from OTP keyboard output |

## Example with independent applications

```toml
version = 1

[build]
board = "waveshare-rp2350-touch-lcd-2.8"

[device]
pin = { secret = "screen" }

[fido]
pin = { secret = "login" }
always_uv = true
min_pin_length = 6

[piv]
pin = { secret = "card" }
puk = { secret = "recovery" }

[openpgp]
user_pin = { secret = "user" }
admin_pin = { secret = "admin" }

[oath]
password = { secret = "oath" }
```

Provide seven separate disposable values in the private file. The
parser checks references and types. Each applet enforces its own policy
during setup. A well-formed file can therefore still fail before your
client starts. For example, a short PIN accepted by one build can fail
on a build with a stricter minimum.

Unknown fields such as `fido.password` are errors. A literal PIN string
in `fido.pin` is also rejected. A display profile requires `--ui` or
`--control` for an interactive run. The profile does not select the
transport, client, test cases or expected outcome.
