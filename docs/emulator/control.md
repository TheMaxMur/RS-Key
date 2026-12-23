<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Control a running key

Run these commands as the user who started the key. If the desktop
already has `alice` open, skip the first command.

```sh
rsk-emu start --name alice
rsk-emu list
rsk-emu status alice
rsk-emu capabilities alice
```

Check `state`, `session`, `attachment` and `actions`. In your application
request a login. From the terminal read `rsk-emu prompt alice`. Answer
once with `rsk-emu touch alice`. Use `rsk-emu deny alice` for a separate
negative attempt when advertised.

## Inspect without taking over

```sh
rsk-emu inspect alice
rsk-emu step alice
rsk-emu events alice --after 0
```

The step marks this point in the key's timeline. An initial cursor of
zero works while the first event is retained. For a live operation
save `seq` from status immediately before triggering it. Pass that
number to `--after` and the matching `session` to `--session`.
Use [the SDK](sdk/input.md) for a continuous subscription.

## Unplug, reconnect or stop

```sh
rsk-emu disconnect alice
rsk-emu connect alice
rsk-emu status alice
rsk-emu stop alice
```

A fresh host path can appear after reconnect. A temporary key disappears
at stop. For a persistent identity use <a id="what-survives-a-restart"></a><a id="use-the-library"></a><a id="select-the-right-instance"></a>[the library](library.md).
See [all commands](reference/cli.md), <a id="use-the-local-api-without-a-library"></a>[the local API](api.md) and
<a id="recover-an-interrupted-session"></a>[recovery](recovery.md).

## Related tasks

- <a id="try-a-disposable-copy"></a><a id="keep-a-key-or-copy-it"></a>[Try a disposable copy](snapshots.md)
- <a id="choose-a-profile"></a>[Choose a profile](profiles.md)
- <a id="select-a-build"></a>[Select a build](builds.md)
- <a id="build-prerequisites"></a>[Build prerequisites](install/source.md)
- <a id="choose-the-device-code"></a>[Choose the device code](backends.md)
- <a id="attestation-profiles"></a>[Attestation profiles](firmware-tests.md)
- <a id="exercise-the-virtual-key-without-a-usb-driver"></a>[Exercise the virtual key without a USB driver](protocol-tests.md)
- <a id="run-the-same-check-in-pytest"></a>[Run the same check in pytest](sdk/pytest.md)
- <a id="choose-which-interfaces-the-os-sees"></a>[Choose which interfaces the OS sees](connections.md)
- <a id="answer-a-request-or-press-the-button"></a>[Answer a request or press the button](desktop/input.md)
- <a id="inspect-requests-and-responses"></a>[Inspect requests and responses](desktop/events.md)
- <a id="record-a-device-session"></a>[Record a device session](recordings.md)
- <a id="revisit-a-failure"></a>[Revisit a failure](reproduction.md)
- <a id="external-usb-consumer"></a>[External USB consumer](external-usb.md)
