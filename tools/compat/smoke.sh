# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

set -euo pipefail

image=${1:?expected a local Lab image}
tests=$(realpath "${2:?expected an OCI archive}")
for transport in usbip usbredir; do
  docker run --rm --pull=never --network none --cap-drop=ALL \
    --mount "type=bind,src=$tests,dst=/tests.tar,readonly" \
    "$image" --transport "$transport" --wait-pcsc --backend both run --oci /tests.tar -- smoke
done
