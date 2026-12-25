# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

# Each archive is built from its standalone Dockerfile in the CI workspace.
set -euo pipefail

for client in hello c-fido python-fido pcsc otp upgrade; do
  python -I "$(dirname "${BASH_SOURCE[0]}")/usb_check.py" --docker-archive "$client.tar"
done

python -I -m pytest -v sdk --cfbkey-backend=both --basetemp="$PWD/runs/sdk-pytest"
