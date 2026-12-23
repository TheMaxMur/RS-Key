<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Profile format version 1

Save a UTF-8 TOML file. The smallest valid profile is one line.

```toml
version = 1
```

Put `version` above the first table. It selects the **file format**.
Use `build.revision` to choose the device code. Unknown fields fail
validation. Omit a setting to keep the selected build's default.

The names below use dotted paths. For example, `usb.product` means
`product` under `[usb]`. Start with a [working example](../profiles.md#pick-an-example)
and validate after each change.

## Board, identity and USB

### Choose the device code

| Field | Type and default | What to set |
| --- | --- | --- |
| `version` | Required integer | `1` |
| `build.board` | String, `"default"` | Button board or one of the touchscreen models below |
| `build.revision` | String, bundled revision | A Git tag, branch or commit. Prepare the [matching build](../builds.md) before starting |
| `build.features` | Array of strings, bundled defaults | Device Cargo features such as `["strict-up"]`. Choose them here or with `--features` |

The **Board & USB** tab uses shorter names than the file.

| Desktop | `build.board` | Backend |
| --- | --- | --- |
| Button | `"default"` | Native or Picoem |
| Touchscreen | `"waveshare-rp2350-touch-lcd-2.8"` | Native or Picoem with the display ELF |
| Touchscreen v2 | `"waveshare-rp2350-touch-lcd-2.8-v2"` | Picoem with matching v2 firmware |

Use **Firmware** for revision and features. A revision takes 1–128
ASCII bytes. Letters, digits, dot, underscore, slash and hyphen are
allowed. It cannot begin with a dot, slash or hyphen, end in a dot
or slash, or contain `..` or `//`.

With `--profile`, leave `--board` out. A profile and `--revision` must
agree. Even `features = []` counts as a feature selection if you also
supply `--features`. A [supplied ELF](../builds.md#pin-the-result)
must use default USB settings.

### Tell the identifiers apart

A library ID selects a saved object. The chip ID belongs to the
emulated board. The USB serial is what the host reads from a
descriptor. Giving a copy another library name can leave its USB
serial unchanged.

```toml
version = 1

[identity]
chip_id = "0102030405060708"

[usb]
vidpid = "RSKey"
serial = "alice-01"
```

This example targets Native. Remove `serial` for Picoem. To use
numeric IDs instead, replace the entire `vidpid` line with `vid = 0x1209`
and `pid = 0xf1d2` on separate lines.

| Field in **Board & USB** | Type and default | Accepted values |
| --- | --- | --- |
| `identity.chip_id` | String, backend supplied | Exactly 16 hexadecimal digits |
| `usb.vidpid` | String, `"RSKey"` | `"RSKey"` gives `1209:f1d2`. `"Yubikey5"` gives `1050:0407` |
| `usb.vid`, `usb.pid` | Integer pair, omitted | Each 1–65535. Select **Custom**. The pair excludes `vidpid` |
| `usb.manufacturer` | String, firmware default | For example `"Example"` |
| `usb.product` | String, firmware default | For example `"FIDO test key"` |
| `usb.serial` | String, backend default | Native only. Bundled Picoem uses the firmware serial `rs-key-0001` |
| `usb.interfaces` | String array, all three | Unique names from `"fido"`, `"ccid"`, `"otp"`. Keep FIDO or CCID |
| `presence.timeout` | Integer, 30 seconds | 10–255 seconds. Required if you include `[presence]` |

Manufacturer, product and serial must be nonempty and contain no control
characters. Each must fit both 31 UTF-8 bytes and 30 UTF-16 code units.
The presence timeout limits the device's wait for a person. It is
independent of the SDK timeout and the automatic response delay.

### Expose only FIDO

Save [usb.toml](../examples/usb.toml). In **Board & USB**, clear
**CCID** and **OTP keyboard**. Set **Product** and **Device presence
timeout** as shown.

```toml
version = 1

[usb]
product = "FIDO test key"
interfaces = ["fido"]

[presence]
timeout = 15
```

[![Board and USB shows only FIDO checked, the product FIDO test key and a 15 second presence timeout](../../images/emulator/usb-settings.png)](../../images/emulator/usb-settings.png)

```sh
rsk-emu profile validate usb.toml
rsk-emu start --name web --profile usb.toml
rsk-emu status web
rsk-emu stop web
```

Compare the following fields from a locally connected key. Both
backends gave these values on macOS and answered GetInfo.

| Field | Value | Meaning |
| --- | --- | --- |
| `build.interfaces` | `["fido"]` | USB functions the device exposes |
| `build.presence_timeout_s` | `15` | Explicit timeout from the file |
| `interfaces` | `["hid"]` | Interface the owner watches on this host |
| `reader`, `otp_hid` | `null` | No local PC/SC reader or OTP path |

Leave `--wait-pcsc` off for this profile. With `--export-only`, the
owner can report `interfaces = []` because a different USB consumer
opens the device.

## Application settings

The USB interface list controls what the OS sees. The application
list controls which applets the key enables. A Cargo feature can
change what the selected firmware implements. Check all three when
a client sees the device but a command fails.

[![FIDO settings need FIDO HID. Card settings and the LED need CCID. An HOTP slot needs both CCID and OTP HID. A local PIN needs a touchscreen](../../images/emulator/profile-interfaces.svg)](../../images/emulator/profile-interfaces.svg)

### PINs & secrets

A **value** is a quoted test string or a one-field reference such as
`{ secret = "alice_pin" }`. The [secrets file](../profiles.md#reuse-a-profile-with-different-values)
maps that name to a string. The profile reader accepts 1–127 UTF-8
bytes without NUL. The device applies its own limits when it receives
the value.

| Field | Editor control | Requirement and effect |
| --- | --- | --- |
| `device.pin` | Screen PIN | Touchscreen only. Use decimal digits. Sets local unlock. Omit it to go through first-use setup |
| `fido.pin` | FIDO Client PIN | FIDO HID. The provisioner accepts 4–63 bytes before device policy checks. Required when setting either option below |
| `fido.min_pin_length` | Minimum PIN length | Integer 4–63. Omit for the build's policy. Choose a PIN that meets the new minimum |
| `fido.always_uv` | Always require user verification | Boolean. Omit for the build's policy. `true` requires verification even if the client would skip it |
| `piv.pin`, `piv.puk` | PIV PIN and PIV PUK | CCID. At most eight bytes each. The PIN authorizes use and the PUK unblocks it |
| `openpgp.user_pin`, `openpgp.admin_pin` | OpenPGP user PIN and admin PIN | CCID. Set PW1 and PW3 independently of PIV |
| `oath.password` | OATH password | CCID. Protects access to the OATH applet |
| `otp.slot1`, `otp.slot2` | HOTP 1 and HOTP 2 | Each seed is 40 hexadecimal digits. Provisioning needs both CCID and OTP HID |

### Applications & LED

| Field | Editor control | Value |
| --- | --- | --- |
| `led.brightness` | Idle LED brightness | Integer 0–255. Omit to keep the existing firmware default |
| `management.enabled` | Choose enabled applications | Nonempty array of application names. Include every applet for which you supply settings |

Both settings require CCID. The list accepts `"fido"`, `"u2f"`,
`"otp"`, `"oath"`, `"openpgp"` and `"piv"`. FIDO and U2F are separate
entries here. Both use the FIDO HID interface.

## Provision several applets together

Use [apps.toml](../examples/apps.toml) to prepare a test key with
independent PIV, OpenPGP and OATH credentials and one programmed
HOTP slot. The repeated byte is a public test seed. Never enroll it
with a service.

```toml
version = 1

[usb]
interfaces = ["fido", "ccid", "otp"]

[piv]
pin = "481930"
puk = "84719263"

[openpgp]
user_pin = "681902"
admin_pin = "57620481"

[oath]
password = "demo"

[otp]
# Public test seed for an isolated emulator.
slot1 = "1212121212121212121212121212121212121212"

[led]
brightness = 50

[management]
enabled = ["fido", "u2f", "piv", "openpgp", "oath", "otp"]
```

[![Applications and LED shows brightness 50, six enabled applications and a Review line listing the settings in apps.toml](../../images/emulator/app-led.png)](../../images/emulator/app-led.png)

Start without a USB consumer so the virtual keyboard cannot type into
your desktop.

```sh
rsk-emu profile validate apps.toml
rsk-emu start --name cards --profile apps.toml --export-only
rsk-emu status cards
rsk-emu stop cards
```

Repeat with `--backend picoem` on the start command. Both engines
reported `["led","management","oath","openpgp","otp","piv"]` in
`build.configured`. These are the six settings groups applied at
creation. The enabled applications are a different list. For a host
check, attach an [isolated consumer](../external-usb.md) and inspect
[Read configuration and OTP status](../desktop/exchanges.md#compare-the-applets).
Expect slot 1 to be programmed. The capture on the exchange page
uses an empty key for comparison.

## Distinguish parse errors from startup errors

First run `rsk-emu profile validate FILE`. Fix one problem and repeat.
Then start a fresh key with the intended backend. A valid file may
still need another image, a different board or a value from a private file.

| Symptom or message | Where to look |
| --- | --- |
| `invalid profile TOML, field or type` | Check spelling, table placement, quotes and types. Use `timeout = 15` and `pin = "04829071"` |
| `unsupported profile version` | Move `version = 1` to the top of the file |
| `presence.timeout must be 10 to 255 seconds` | A value of 9 is below the minimum |
| `invalid USB interfaces` | Remove duplicates and keep FIDO or CCID |
| `card provisioning needs CCID` | Restore CCID or remove the settings that need it, including LED and management |
| `HOTP slots require OTP HID` | Keep `"otp"` alongside `"ccid"` |
| `management.enabled excludes configured piv` | Include PIV or remove the `[piv]` table |
| `FIDO settings require fido.pin` | Supply a test PIN alongside the FIDO policy |
| Validation passes but startup rejects `device.pin` or `usb.serial` | Select a touchscreen for local unlock or Native for a custom USB serial |
| Validation passes but startup rejects a reference | Check the file owner, permissions, entry name and value type |
| `unsupported device feature` or a missing build | Check the [feature list for this revision](../builds.md#read-the-selection-before-building), then build for the selected backend |
