<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run an image and save output

Use Docker and a Linux launcher. The same test can also run in the guest shell.

```sh
rs-key-lab exec -- ls /dev
docker build -t my-lab-test .
rs-key-lab --out output --results runs run my-lab-test
cat output/native/device
cat runs/native/1/result.json
```

Expect a hidraw path and code 0. Running the image alone reports a missing device. Use a fresh output directory for each run.
