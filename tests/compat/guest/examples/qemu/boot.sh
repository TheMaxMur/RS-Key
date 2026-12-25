# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

set -eu
exec qemu-system-x86_64 -m 2048 -snapshot -nic none \
  -drive "file=${1:?expected a guest disk},format=qcow2,if=virtio" \
  -device qemu-xhci,id=cfbkusb \
  -chardev "socket,id=key,path=$PWD/sockets/key" \
  -device usb-redir,bus=cfbkusb.0,chardev=key
