<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Read a Lab result

For a successful test, the client must pass and the launcher must
finish. A client can print a success message just before the VM is lost.
Begin with a simple recorded command in an empty host directory.

```sh
rs-key-lab --results runs exec -- true
cat runs/native/session.json
cat runs/native/1/result.json
```

## Find the evidence

```text
runs/
└── native/
    ├── session.json
    └── 1/
        ├── result.json
        ├── stdout
        └── stderr
```

`--backend both` adds `picoem/` at the same level as `native/`.
Each completed round has a one-based directory even for a single run.
`stdout` and `stderr` are byte streams. For `with-key`, enabling `--results`
also captures and forwards the host command's streams. `--out` collects
[application files](files.md) separately.

The following excerpts are illustrative. This session summary omits
the build object, which identifies the selected device binary and features.

```json
{"kind":"client","status":0,"clock":"host","seconds":47.2,"message":""}
```

The corresponding round has its own duration, measured around the
client command. It can be much shorter than the total VM session.

```json
{"backend":"native","transport":"usbip","round":1,"kind":"client","code":0,"seconds":0.01,"message":"","stdout":"stdout","stderr":"stderr"}
```

## Interpret status

| Kind | Launcher status |
|---|---|
| client | Test exit code |
| signal | 128 plus signal number when the OS reports a signal. The round records the negative signal number. |
| setup, lost | 125, including a guest that exits without a result |
| timeout | 124 |
| cancelled | 130 |

A container runtime can already have converted the signal to an exit
code. Invalid CLI syntax exits 2. A failure before a backend starts can
leave no round report. Capture launcher stderr too.

With several backends or rounds the launcher returns the first nonzero
status. Inspect every requested backend. Never infer the cause from a
number alone. Try a client that deliberately returns 125.

```sh
rs-key-lab --results refused exec -- sh -c 'exit 125'
```

Read `refused/native/1/result.json` after the expected failure.
`kind=client` means your command ran and exited 125. A session with
`kind=lost` and `status=125` means the infrastructure failed, even
if round 1 contains `kind=client` and `code=0`. A missing backend or
round also makes a requested run incomplete.

In Python, [Run.wait()](sdk-reference.md#run-and-result) checks completeness
and launcher status. Call `check()` on every returned result. On a
`RunError` keep the partial reports for diagnosis.

## Repeat a test

Use the [sample image](project.md) with the default USB/IP guest.

```sh
rs-key-lab --repeat 3 --out files --results attempts run my-fido
```

One guest imports the image once. Each round uses its own writable layer,
fresh copy of the starting key state and a new USB attachment. This is
useful for comparing identical starting conditions. To enroll in one
invocation and sign in later, use a [working store](storage.md).

Expect `attempts/native/1` through `attempts/native/3` plus one session
summary. Repeated client files appear under `files/native/1` through
`files/native/3`. For one round, exported files go directly into
`files/native`. The backend time budget covers all rounds.
