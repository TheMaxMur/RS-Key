<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Repeat the sign-in from a terminal

Use the [same client and prepared pair](sign-in.md#set-up-the-display-key).
The following commands work without a window or SDK. Run them in the
example directory. Keep the socket in a private directory.

```sh
mkdir -m 700 sockets
rs-key-lab --offline --restore ~/.lab/ready --control sockets/key exec -- python3 -c "$(cat check.py)" uv
```

In a second terminal in that directory, define a shortcut and inspect
the current request.

```sh
lab_key() {
  rs-key-lab --control sockets/key "$@"
}
lab_key device prompt
```

Read each prompt and replace `ID` with its fresh `request`. For `null`,
wait for the screen to finish drawing. The client can replace onboarding
with the first access request. Reply once per request.

| Purpose | Command |
|---|---|
| `onboarding` | `lab_key --request ID --choice skip device select` |
| `hold` or `save` | `lab_key --request ID device approve` |
| `fido` | `lab_key --request ID device enter-pin` |

For example, after a `confirmation` with `purpose` equal to `hold`,
copy the opaque `request` in that response into the approve command.
The next `pin` request has a different ID. A successful delivery proves
that the input reached the controller. Check the client verdict in the
first terminal.

Type the disposable FIDO PIN when asked. Repeat `lab_key device prompt`
between replies. The first terminal must show `Verified on-device UV`
and `Verified assertion`. Try `--backend picoem` or `--transport usbredir`
on the first command to change the device or transport.

## Try a different build offline

Build the button variant with a stricter PIN policy while you have
access to the build dependencies. The command on macOS uses the matching
Docker builder. The second command reuses the cached build.

```sh
rs-key-lab --features strong-pin build
rs-key-lab --offline --features strong-pin exec -- python3 -c "$(cat check.py)"
```

For a display key with extra features, add them to the profile and
[prepare a new pair](profiles.md#choose-features). A prepared key selects
the build it was created with.

## Run the same screen flow in pytest

With the [SDK and pytest plugin](sdk.md) installed in Python 3.11 or later,
run the supplied test. Only the controller reads the private file. The
guest client gets no test PIN.

Save the following as [test_uv.py](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/python-fido/test_uv.py) next to `check.py`.
[Install the plugin](pytest.md) in the environment running pytest.

```python
{{#include ../../tools/lab/examples/python-fido/test_uv.py}}
```

```sh
export LAB_TEST_INPUT="$HOME/.lab/test.toml"
pytest -q test_uv.py --rskey-offline --rskey-backend both --rskey-restore ~/.lab/ready
```

The test checks the purpose before each reply and verifies both client
messages. Keep the prepared state, PIN file and raw output private.
