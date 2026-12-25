<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Check older device-generated RSA keys

Before build `0x0BF3`, a device-generated RSA key could use adjacent primes.
Its public modulus alone then reveals both private factors in one Fermat step.
Updating the firmware protects new generation; it cannot repair an existing key.
Imported keys were not produced by this search.

Export the public key as a PEM public-key file and run this check. It needs no
PIN or private-key export, and prints neither factor:

```sh
nix develop -c python - public.pem <<'PY'
import math
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = serialization.load_pem_public_key(Path(sys.argv[1]).read_bytes())
if not isinstance(key, rsa.RSAPublicKey):
    raise SystemExit("Expected an RSA public key")
n = key.public_numbers().n
a = math.isqrt(n)
if a * a < n:
    a += 1
difference = a * a - n
b = math.isqrt(difference)
if b * b == difference:
    raise SystemExit("VULNERABLE: replace this RSA key and its public-key bindings")
print("Not factored by the adjacent-prime check; this is not a general key audit")
PY
```

Treat a vulnerable key as compromised even if no misuse is visible. Generate its
replacement with corrected firmware or a trusted external generator, update its
certificates and relying parties, and revoke the old public key where applicable.
Keep any old decryption key available for controlled migration of existing data.
The update preserves old key records and does not delete or regenerate them.
