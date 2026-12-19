<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Test PIV and OpenPGP through PC/SC

A FIDO HID node can be ready before a smart card reader. Request
`--wait-pcsc`. The guest waits for the reader belonging to the attached
virtual device. Your application still opens the connection and checks
the response.

## Select the PIV application

Save this [client](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/pcsc/select_card.py)
as `select_card.py` on the host. The managed guest includes pyscard.

```python
{{#include ../../tools/lab/examples/pcsc/select_card.py}}
```

```sh
rs-key-lab --wait-pcsc exec -- python3 -c "$(cat select_card.py)"
```

Expect a reader name followed by `9000`. That status proves the selected
applet answered. The program does not try a PIN or change any card data.
Without `--wait-pcsc` the environment lacks `RSK_LAB_READER` and the
program refuses to pick an arbitrary reader.

## Select OpenPGP instead

In a copy of the program named `select_pgp.py` replace the `aid` line
inside `try` with `aid = bytes.fromhex("d27600012401")`. Keep the
indentation. Run it against each emulator.

```sh
rs-key-lab --backend both --wait-pcsc exec -- python3 -c "$(cat select_pgp.py)"
```

Require `9000` on each backend. If the second test is missing, inspect
the session for that backend. See [PC/SC diagnostics](card-help.md).

## Use your own client stack

Save this [Dockerfile](https://github.com/TheMaxMur/RS-Key/blob/develop/tools/lab/examples/pcsc/Dockerfile) next to `select_card.py`. The image provides its
own client library. The guest provides pcscd and the reader driver.

```dockerfile
{{#include ../../tools/lab/examples/pcsc/Dockerfile}}
```

```sh
docker build -t select-card .
rs-key-lab --wait-pcsc run select-card
```

To test a PIN entered on the device, continue to
[CCID Secure](secure.md). A successful SELECT alone does not exercise
the on-device keypad.
