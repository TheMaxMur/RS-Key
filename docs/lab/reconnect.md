<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Unplug a key during registration

This test has two processes. The guest application starts a registration.
The host test disconnects the key while that request is waiting for a
touch. The application must reopen the new device and complete a fresh
operation. The old touch request must be unusable.

Use a Linux launcher, Docker and the [pytest plugin](pytest.md).
Start in an empty directory with the four files below. The same
[example sources](https://github.com/TheMaxMur/RS-Key/tree/develop/tools/lab/examples/sdk)
are available together.

```mermaid
sequenceDiagram
    participant App as Guest application
    participant Key as Virtual key
    participant Test as Host test
    App->>Key: Register
    Key-->>Test: Touch request A
    Test->>Key: Disconnect
    Key-->>App: I/O error
    Test->>Key: Reconnect
    Test->>Key: Answer A
    Key-->>Test: Stale request
    App->>Key: Reopen and register
    Key-->>Test: Touch request B
    Test->>Key: Answer B
    App->>Key: Request assertion
    Key-->>Test: Touch request C
    Test->>Key: Answer C
    Key-->>App: Signed response
```

## Guest application

Save the first file as `check.py`. It uses `RSK_LAB_LIVE_HID` for a
controlled OCI session. Lab refreshes both that path and the kernel
names visible to applications that discover HID devices themselves.
After a disconnect, close existing handles even if the device returns
under the same name. The client treats a completed first registration
as a failed test. It waits up to 90 seconds for the device path to return.

```python
{{#include ../../tools/lab/examples/sdk/check.py}}
```

Save the recovery operation as `verify.py` in the same directory. It
opens a new handle, registers again and verifies the signed response.

```python
{{#include ../../tools/lab/examples/sdk/verify.py}}
```

Save this as `Dockerfile`. Only the guest code enters the image.

```dockerfile
{{#include ../../tools/lab/examples/sdk/Dockerfile}}
```

## Host controller

Save this as `test_device.py`. The test triggers the disconnect only
after the key asks for presence. A second job checks cancellation during
a pending operation.

```python
{{#include ../../tools/lab/examples/sdk/test_device.py}}
```

Build the image and run one case for each backend.

```sh
docker build -t touch-test .
python -m pytest -v test_device.py --rskey-backend both --rskey-manual --rskey-transport usbredir
```

Expect two passing cases. Omit `--rskey-manual` as a negative control.
The initial assertion should fail before the test starts an image.
To compare host controllers, repeat with `--rskey-transport usbip`.
Keep the results separate.

## Adapt the pattern

A disappearing device can end an operation after the key processed it.
This test uses disposable state and requires a fresh registration. For
stateful applications, inspect the outcome before deciding whether a new
operation is appropriate. After every replug discard old handles and
[request identifiers](control.md#events-and-presence).
