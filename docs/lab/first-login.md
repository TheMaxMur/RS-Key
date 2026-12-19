<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Your first authentication

Start in an empty directory on your computer. You can use the
[Nix launcher or Docker](install.md). On Windows, use Docker Desktop
and PowerShell 7.3 or later. This example needs no accounts, browser,
network service or Python installation on the host.

You will play both sides of a local test. The client asks the key to
register a credential for `lab.example`. The test keeps the returned public
key, sends a new challenge and verifies the signed response.

## Write the client

Save the following as `login.py`. It opens only the HID path supplied by
Lab. The relying party and user exist only for this run.

```python
import os
from hashlib import sha256

from fido2.ctap2 import Ctap2
from fido2.hid import open_device

rp = "lab.example"
with open_device(os.environ["RSK_LAB_HID"]) as device:
    key = Ctap2(device)
    print("Versions", key.info.versions)
    registration = key.make_credential(
        os.urandom(32),
        {"id": rp},
        {"id": os.urandom(16), "name": "lab"},
        [{"type": "public-key", "alg": -7}],
    )
    credential = registration.auth_data.credential_data
    if credential is None:
        raise SystemExit("No registration")
    print("Registered", rp)

    challenge = os.urandom(32)
    reply = key.get_assertion(
        rp, challenge, [{"type": "public-key", "id": credential.credential_id}]
    )
    data = reply.auth_data
    if data.rp_id_hash != sha256(rp.encode()).digest() or not data.is_user_present():
        raise SystemExit("Unexpected RP or missing user presence")
    credential.public_key.verify(bytes(data) + challenge, reply.signature)
    print("Verified assertion")
```

## Run it

In the same **host** directory, use the launcher or the
[Bash or Zsh function](install.md#docker-alone).

```sh
rs-key-lab exec -- python3 -c "$(cat login.py)"
```

On [Windows](docker.md#windows-and-docker-desktop), run this in
PowerShell with its default native argument handling.

```powershell
docker run --rm ghcr.io/themaxmur/rs-key-lab exec -- python3 -c (Get-Content -Raw .\login.py)
```

Your shell reads the file and passes its source as a single argument.
Python runs **in the guest**, which includes python-fido2. The current
directory stays on the host. Keep private inputs out of the command.

A successful client prints a list of supported versions followed by

```text
Registered lab.example
Verified assertion
```

The second line means the credential registered in this run signed the
fresh challenge. The application checked the signature. The standard
button supplied user presence automatically. This test makes no claim
about a PIN or browser interaction.

## Run the firmware

Insert `--backend picoem` before `exec` in the command you just used.
With the launcher, run

```sh
rs-key-lab --backend picoem exec -- python3 -c "$(cat login.py)"
```

Now the same Python code talks to the firmware running on an emulated
RP2350. Allow extra startup time. The key has a different identity and the
test creates another registration. For a comparison in one command use
`--backend both`. Lab runs the two sessions in sequence.

## Make the test fail

Change the final `print("Verified assertion")` to
`raise SystemExit("Intentional test failure")` and run the first command
again. Expect a nonzero exit even though the key answered. Restore the
line before continuing. If you see no client output, check the launcher's
stderr and [the startup checklist](startup.md).

Next [package the client](project.md), [try a display](sign-in.md)
or [keep a registration across runs](storage.md).
