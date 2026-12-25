# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""cfbk — the cfb-Key device CLI.

One command consolidating the host-side tools: device status, wallet-style seed
backup, verified flashing of a release image, secure-boot provisioning, OTP-MKEK
burn/lock, FIDO management, LED config, OpenPGP reset, and hands-free reboot. Run
from `nix develop` (the flake provides `cfbk` on PATH and all Python deps) or as
`python -m cfbk`.
"""
__version__ = "0.3.63"
