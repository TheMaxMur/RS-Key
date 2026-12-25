<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Control a running key

You can start a key in one terminal, inspect it in another and answer
a browser prompt from either the desktop or the CLI. The key stays in
its own process until you stop it. Run the commands as the same user
with the same `CFBK_EMU_HOME`.

[![The application uses USB. An observer reads events while a controller sends input to the same owner.](../images/emulator/control-clients.svg)](../images/emulator/control-clients.svg)

## Try the CLI without a USB driver

Start a temporary key. `--export-only` leaves USB/IP listening on loopback.
You can try the controls even with no USB client connected.

```sh
cfbk-emu start --name demo --export-only
cfbk-emu list
cfbk-emu status demo
cfbk-emu prompt demo
```

Look for `state` set to `exported`, `listening` true and `host` false.
`prompt` prints `null` because nothing needs your input. Add a marker,
then read the timeline twice.

```sh
cfbk-emu step demo
cfbk-emu events demo --after 0
cfbk-emu events demo --after 2 --timeout 1
```

On an idle, fresh Native key, the first page contains **#1 listening**
and **#2 step**. The second call waits one second and returns `[]`.
`--after` excludes the marker itself. If your step has a different
number, use that number instead of `2`.

[![A terminal shows a null prompt, step 2, an empty page and the expected rejection of connect on an export-only key.](../images/emulator/cli-demo.png)](../images/emulator/cli-demo.png)

The last line shows what happens if you try `cfbk-emu connect demo`.
This key expects an [external USB consumer](external-usb.md).
To use the browser on this computer, stop the demo and start a locally
attached key below.

## Inspect without taking over

Keep `demo` running. In another terminal, try these reads while someone
else controls the key.

```sh
cfbk-emu capabilities demo
cfbk-emu inspect demo
cfbk-emu prompt demo
```

`capabilities` returns the same record as `status`. Look at `actions` for
what this configuration supports. `inspect` adds recent history and the
prompt. A new request can arrive between those reads. For a live feed,
start [the event watcher](api.md#follow-one-key) before the operation.

<a id="select-the-right-instance"></a>

**Several keys running?** Use the name from `list` on every command.
For a [saved key](library.md), you can also use its device ID. If someone
stops a key and reuses the name, its `session` changes. Pass the original
`--session` on writes to catch that change.

### Reserve input for a short operation

`step` writes to the timeline, so it needs the current lease if someone
has claimed input. Run one of these blocks as a unit. The lease lasts
15 seconds. Keep the token private.

**Linux and macOS**

```sh
lease=$(cfbk-emu claim demo | python3 -c 'import json,sys; print(json.load(sys.stdin)["lease"])')
cfbk-emu step demo --lease "$lease"
cfbk-emu yield demo --lease "$lease"
```

**Windows PowerShell**

```powershell
$lease = (cfbk-emu claim demo | ConvertFrom-Json).lease
cfbk-emu step demo --lease $lease
cfbk-emu yield demo --lease $lease
```

Between `claim` and `yield`, `cfbk-emu step demo` without the token fails
with `busy`. Other clients can still read events. For longer tests, the
[SDK renews the lease](desktop/handoff.md). Use `take-control` only if
you intend to interrupt the current controller.

```sh
cfbk-emu stop demo
```

To repeat with the firmware image, start with
`cfbk-emu start --name demo --backend picoem --export-only` and follow the
same steps. Stop that key too.

## Answer a browser request

Use the [sample site](first-key.md#start-the-sample-site) and a working
[local USB connection](connections.md). If you already have `alice` open
in the desktop, skip `start`. Otherwise use a fresh button key.

```sh
cfbk-emu start --name alice
cfbk-emu status alice
cfbk-emu step alice
```

Wait for the local key to be connected. Click **Register** on the site,
choose the USB security key and leave the browser waiting. In a terminal
read the pending request.

```sh
cfbk-emu prompt alice
```

Check the request in [Events](desktop/events.md). On a manual button
key, look for `kind` of `presence` and `touch` in the prompt's `actions`.
If `prompt` prints `null`, wait for the browser to ask for a touch
and read it again. A `GetInfo` exchange alone needs no answer.

For a manual check, run `cfbk-emu touch alice` once. The CLI looks up the
current prompt. Confirm registration on the site. On a subsequent
**Sign in**, try `cfbk-emu deny alice` if that prompt offers `deny`.
The site should refuse the login. Start a new sign-in and touch again.
In the same flow Native offered both answers and Picoem offered only
`touch`.

### Bind the answer to the prompt you inspected

When two clients share a key, a later prompt could replace the one you
saw. On a **new** sign-in, save the prompt first. This PowerShell example
lets you inspect the saved object before deciding to touch.

```powershell
$p = cfbk-emu prompt alice | ConvertFrom-Json
$p
```

If the request is yours, send its exact token.

```powershell
if ($p.actions -contains 'touch') {
    cfbk-emu touch alice --session $p.session --request $p.request
}
```

On Linux or macOS you can keep the same check in a short Python script.
Run it only when you want to approve the pending sign-in.

```python
import json
import subprocess

p = json.loads(subprocess.check_output(["cfbk-emu", "prompt", "alice"]))
if not p or "touch" not in p["actions"]:
    raise SystemExit("No touch request")
subprocess.run(["cfbk-emu", "touch", "alice", "--session", p["session"],
                "--request", p["request"]], check=True)
```

A `stale` error means the answer no longer applies. Inspect the new
prompt before deciding what to do. For a display, follow the
[screen prompts](desktop/input.md) or try [selection from the CLI](reference/cli.md#answer-a-screen-prompt).

## Unplug, reconnect or stop

On a locally attached key, close open card or HID handles first.

```sh
cfbk-emu disconnect alice
cfbk-emu connect alice
cfbk-emu status alice
cfbk-emu stop alice
```

<a id="what-survives-a-restart"></a>

Reopen the host interfaces using the new `attachment` and paths. A
disconnect keeps the owner alive. `restart` reboots the worker. `stop`
ends the session and discards this temporary key's credentials.
<a id="use-the-library"></a>To keep a registration, [create a saved
key](library.md) before registering.

See the [command reference](reference/cli.md),
<a id="use-the-local-api-without-a-library"></a>[Control API examples](api.md)
and <a id="recover-an-interrupted-session"></a>[recovery guide](recovery.md).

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
