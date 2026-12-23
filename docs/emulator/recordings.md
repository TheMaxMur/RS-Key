<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Record and measure a session

Use a fresh output directory and a local button key. Start the recording
with the key so the first connection is included. This example marks
one application step and measures two disconnect and connect pairs.

```sh
rsk-emu start --name alice --record reports
rsk-emu step alice
rsk-emu cycle alice --count 2 --timeout 120
rsk-emu stop-recording alice
rsk-emu stop alice
rsk-emu show-report reports
```

You can also watch a series in **Tests & recordings**. In the example
below the terminal requested two cycles. The form still holds its own
defaults for the next run. Read `completed` in the result row.

[![Two completed connections and elapsed milliseconds under the reconnect controls](../images/emulator/cycles.png)](../images/emulator/cycles.png)

For an already running device use `rsk-emu record reports --name alice`.
Save the path printed by `stop-recording`. When the parent directory
contains several runs pass the specific child directory to report tools.

[![Tests and recordings with Finish recording on the left and reconnect parameters on the right](../images/emulator/recording.png)](../images/emulator/recording.png)

Choose **Tests & recordings → Start recording**, then **Finish recording**
before copying any files. **Run reconnect test** preserves flash. Set the
interval in milliseconds and timeout in seconds. Use **Cancel reconnects**
or `rsk-emu cancel-cycle alice` from another terminal to cancel the series.
Read the completed iteration count. A transport fault needs a separate
[recovery check](recovery.md).

## Read the files

[![Offline timeline filtered to the application step with timings from two reconnects](../images/emulator/report.png)](../images/emulator/report.png)

The initial connection accounts for the third connect sample in this
run. The two reconnects took 211 and 219 ms. These are host observations
from one Mac. Two samples cannot predict a typical deployment.

* `report.json` holds the build, platform, transport, event timeline and
  summary. Inspect `stats.counts`, `first_failure`, `open_requests` and
  `unmatched_ends` before trusting timing summaries. Prompt time includes
  the human wait. A prompt already open at capture start lacks a start time.
* `index.html` opens locally. Filter by event type, request or cycle.
  Use the slider, **Previous** and **Next** to compare before and after.
  **Open recording** in the desktop accepts a directory, JSON or ZIP.
* `trace.zip` includes both files and `manifest.json`. The format is
  version 2. A recording keeps at most 4096 rows including a terminal
  row. Check `complete`, `truncated` and `omitted`. A truncated recording
  can finish cleanly and still lack intermediate events.

Keep original files private. The recorder drops live payload details.
Review metadata, identifiers, step timing, paths and other test output
before sharing even a summary. A report contains observations. Keep the
test verdict and [starting state](reproduction.md) separately.

## Stop a series early

On a connected button key named `trial` run
`rsk-emu cycle trial --count 5 --interval 3000 --timeout 45`.
After the first reconnect issue `rsk-emu cancel-cycle trial` in another
terminal. The series command exits nonzero. Here it printed

```text
rsk-emu: "cancelled": "completed 1 of 5 reconnects"
```

Look for `cycle-interrupted` and check `rsk-emu status trial`. The
completed count depends on when you cancel. Stop the device separately.
