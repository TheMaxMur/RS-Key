# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

# Run from the independent client directory with the wheel installed.
set -euo pipefail

rs-key-lab --out output --results runs run --docker-archive hello.tar
test -s output/native/device
test -s runs/native/1/result.json
rs-key-lab run --docker-archive c-fido.tar
rs-key-lab --backend both run --docker-archive python-fido.tar
rs-key-lab --wait-pcsc run --docker-archive pcsc.tar
rs-key-lab --otp-hid run --docker-archive otp.tar
rs-key-lab --store original --out exported run --docker-archive upgrade.tar -- enroll
rs-key-lab --store original snapshot backup
rs-key-lab --restore backup --input exported/native run --docker-archive upgrade.tar -- verify

python -I -m pytest -v sdk \
    --rskey-backend=both --rskey-manual --rskey-transport=usbredir \
    --basetemp="$PWD/runs/sdk-pytest"
