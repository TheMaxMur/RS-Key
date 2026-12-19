<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run a client with a configured key

Start with your own local test image. Its entrypoint should open the device
at `RSK_LAB_HID`. The client can set its own PIN during the test.

```sh
rs-key-lab run my-tests
```

## Start with a PIN

If the test needs a key that already has a FIDO PIN, save this as `pin.toml`.

```toml
version = 1

[fido]
pin = { secret = "login" }
```

Keep the profile in your project. Store only disposable test values in a
private directory outside the project. Create `~/.lab/secrets.toml` with
mode 0600. Set the top-level string `login` to your test PIN. Use quotes
to preserve leading zeros. On a Linux terminal you can omit `--secrets`
and enter the value when prompted.

```sh
rs-key-lab --profile pin.toml --secrets ~/.lab/secrets.toml run my-tests
```

Lab configures a fresh key through a separate client and checks the settings
after a cold start. Your image gets the configured device. Supply the test
input to your client separately. Keep secrets, state, caches and reports
outside `--input`. Client stdout, stderr and exported files are your
responsibility.

The setup client uses CTAP for FIDO and the virtual USB CCID interface
for PIV, OpenPGP and OATH. It sends each change once and checks the
response. After reboot it reads the advertised FIDO settings and verifies
the configured PIV and OpenPGP PINs and OATH password. Use your client to
test the FIDO PIN.
It checks the response to a PUK change without consuming a recovery
attempt. To test your own PC/SC stack, run the client with `--wait-pcsc`.

## Reuse a starting point

```sh
rs-key-lab --backend both --profile pin.toml --secrets ~/.lab/secrets.toml prepare ~/.lab/ready
rs-key-lab --backend both --restore ~/.lab/ready run my-tests
```

Each invocation copies the stopped state. Run again to start with the
original retry counters. Use a new destination for each preparation.
Native and picoem have separate stores and identities. The manifest binds
each store to its build and checks the flash and OTP files. Keep the whole
directory private. A copy retains the original device identity.

Use `--store ~/.lab/work` to continue a session across commands. A profile
can initialize an empty store once. Leave the profile off on later runs.
Use `--restore` for a prepared directory. A restore carries no active
authorization, pending touch or RAM state.

## Choose features

The standard build uses the default board and no extra Cargo features.
Change the build independently of the PIN. With the Linux Nix launcher
you can prepare a custom build in advance.

```sh
rs-key-lab --backend both --features strong-pin build
rs-key-lab --offline --backend both --features strong-pin --profile pin.toml --secrets ~/.lab/secrets.toml run my-tests
```

For a local checkout set `RSK_LAB_SOURCE="git+file://$PWD"` before building.
An installed launcher uses its pinned revision. `build` reads no secret
values. `--offline` requires bundled or cached artifacts. `--cache DIR`
chooses the build cache. Use `version` with the same options to check hashes
and resolved features.

To keep build settings in the profile, add a `[build]` section with
`features = ["strong-pin", "strict-up"]`. Choose either this field or
`--features`. With a supplied `--image` or `--emulator`, leave the feature
list empty. Lab cannot attest the flags of an external binary.

On macOS the Nix wrapper invokes the separate builder for custom builds.
For local images set `RSK_LAB_IMAGE` and `RSK_LAB_BUILDER_IMAGE` to matching
tags. The builder needs access to its dependencies. The runtime has no
Docker socket or build toolchain. With Docker directly, use a dedicated
cache that the runtime user can read.

```sh
mkdir -p cache
docker run --rm -v "$PWD/cache:/cache" ghcr.io/themaxmur/rs-key-lab-builder:develop --cache /cache --features strong-pin
docker run --rm --network none -v "$PWD/cache:/cache:ro" ghcr.io/themaxmur/rs-key-lab:develop --cache /cache --offline --features strong-pin version
```

Pin both images to the same `sha-<commit>` for repeatable CI.

## Use the screen

Save this as `display.toml`. Use a numeric test PIN for the keypad.

```toml
version = 1

[build]
board = "waveshare-rp2350-touch-lcd-2.8"

[fido]
pin = { secret = "login" }
```

Install the optional window with `nix profile install .#rs-key-lab-ui`
in place of the ordinary launcher. It includes Tk on the host. Linux
needs a display. Docker runs the guest without access to the desktop.

```sh
rs-key-lab --profile display.toml --secrets ~/.lab/secrets.toml --ui run my-tests
```

Wait for **Touch sensor ready**. The first screen can appear before the
firmware polls for input, especially on picoem. A short click on picoem
lasts until the sensor samples it, up to 150 ms of chip time or two seconds
on the host. Moving off the screen or losing focus releases it immediately.
Choose **Continue without PIN** to skip the local lock.
Request required user verification in your application. Read the approval
prompt, hold the button and enter the FIDO PIN when asked. Check the client
result and the signed authenticator data. A successful click only records
input. A browser can choose a different verification method.

Use **Return control** to let a script take over. Closing a window started
with `--ui` cancels its command. To attach a separate window to an existing
manual or display key, use `rs-key-lab --control sockets/key ui`.
Closing an attached window leaves the owner running. The USB device stays
in the guest or on the Linux host selected by the command.

## Other settings

| Section | Supported settings |
|---|---|
| `[build]` | `board` defaults to `"default"`. The display board also has a `-v2` variant for the second touch controller. |
| `[device]` | `pin` sets the local display lock. After restoration, unlock it separately. |
| `[fido]` | `pin`, optional boolean `always_uv`, optional integer `min_pin_length`. The FIDO PIN also serves built-in UV. |
| `[piv]` | `pin`, `puk` |
| `[openpgp]` | `user_pin`, `admin_pin` |
| `[oath]` | `password` |

Use a named secret for every PIN, PUK and password. Each application
enforces its own policy. A failed setup stops before your client starts.
See [control without a window](control.md#operate-the-panel-from-a-terminal)
and the [pytest example](sdk.md#start-with-a-profile).
