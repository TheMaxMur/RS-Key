<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Verify a PIN on the card reader

CCID Secure lets a PC/SC client ask the reader to collect a PIN.
Test it when the application must use a reader keypad. Start with a
[display profile](profiles.md#use-the-screen), the UI launcher and the
[card selection test](cards.md). A standard button key has no keypad.

## Check the driver first

Save this as `reader.py`. The code queries the reader's PC/SC Part 10
feature list. It does not submit a PIN.

```python
import os
from smartcard.System import readers
from smartcard.pcsc.PCSCPart10 import (
    FEATURE_VERIFY_PIN_DIRECT, getFeatureRequest, hasFeature,
)

reader, = [r for r in readers() if str(r) == os.environ["RSK_LAB_READER"]]
connection = reader.createConnection()
connection.connect()
try:
    features = getFeatureRequest(connection)
    print("Direct verification", bool(hasFeature(features, FEATURE_VERIFY_PIN_DIRECT)))
finally:
    connection.disconnect()
```

Start with the button as a negative control. For the second run save
a board-only file `screen.toml` so no test PIN is needed for discovery.

```toml
version = 1

[build]
board = "waveshare-rp2350-touch-lcd-2.8"
```

```sh
rs-key-lab --wait-pcsc exec -- python3 -c "$(cat reader.py)"
rs-key-lab --profile screen.toml --ui --wait-pcsc exec -- python3 -c "$(cat reader.py)"
```

Expect `False` on the button and `True` on a supported display and
driver combination. If the reader is visible but the second call returns
`False`, check the guest's CCID driver before testing user interaction.

## Exercise your application's direct verification

Use the relevant [PIV or OpenPGP profile field](profile-reference.md).
Select the applet on the same connection. Your client must call the
control code returned for `FEATURE_VERIFY_PIN_DIRECT` with its supported
verification request. Check which keypad the key presents, supply the
test value there, and require a successful status from the applet.
Run a separate refusal case and require a failed client operation.

| Observation | Evidence |
|---|---|
| Reader descriptor advertises a PIN pad | Device capability |
| Driver returns the direct verification feature | PC/SC support |
| Key presents `pin / piv` or `pin / openpgp` | Requested input is on the expected device screen |
| Direct operation returns `9000` after entry | Selected application accepted verification |

An ordinary host-supplied VERIFY follows a different path. In particular,
a timeout on SELECT precedes all keypad input. See
[the display picoem limitation](card-help.md#transaction-failed-before-the-pin-prompt).
