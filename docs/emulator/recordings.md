<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Record and measure a session

A recording answers questions about the key. Did a request arrive?
How did the user respond? How long did USB take to come back? Keep the
application's own test result too. A key can record a refusal, close
cleanly and leave the user signed out.

| What you need | Start here |
| --- | --- |
| Try a recording on a machine without a USB driver | [Record a marker](#record-a-marker-without-usb) |
| Capture a failure in an application you already have open | [Start on a running key](#capture-one-application-operation) |
| Measure repeated disconnects | [Run a reconnect test](#measure-two-reconnects) |
| Repeat a sign-in with the same credential | [Save the starting state before recording](reproduction.md#prepare-a-registered-key) |

## Record a marker without USB

Work in a new directory. Launch a temporary key and start recording at
boot. Leave the loopback export unattached.

```sh
cfbk-emu start --name demo --export-only --record first
cfbk-emu step demo
cfbk-emu stop demo
cfbk-emu show-report first
```

`step` inserts a marker you can find later. `stop` finishes the recording
and stops the temporary key. The report stays on disk. In this idle run
the following fields came from `report.json`. The extract omits the
build, identifiers, timings and event array.

```json
{
  "version": 2,
  "complete": true,
  "truncated": false,
  "omitted": 0,
  "stats": {
    "counts": {"start": 1, "listening": 1, "step": 1, "stopped": 1},
    "first_failure": null,
    "open_requests": 0,
    "unmatched_ends": 0
  }
}
```

Run `cfbk-emu show-trace first` to see the events in order. You should
see the marker between `listening` and `stopped`. There was no USB
client, so there are no connection or presence samples. Keep `first`
for the [one-marker replay](reproduction.md#repeat-the-marker-without-usb).

## Capture one application operation

Suppose `alice` is [connected to the sample site](first-key.md) and
already registered. Leave the site signed out. Start a recording **before**
you click **Sign in**.

```sh
cfbk-emu record login --name alice
cfbk-emu step alice
```

1. Click **Sign in** and select the USB key. Read `cfbk-emu prompt alice`.
2. On a manual button key, run `cfbk-emu touch alice` once for your
   prompt. On a display key, [answer on the screen](desktop/input.md).
3. Wait for the site to accept or reject the login. Save that result.
   Finish the recording even if the operation failed.

```sh
cfbk-emu stop-recording alice
cfbk-emu status alice
cfbk-emu show-trace login
```

`stop-recording` prints the directory under `record`. Save that path.
The key is still running and `status.record` is now `null`. Look for
`step` and the next `GetAssertion` that required input. Match its
[response by request number](reference/events.md#read-a-sign-in).

Starting with `record` captures only the interval you choose. To
include boot and the first USB attachment, use `--record` at launch.
An operation already waiting at capture start can leave an end event
with no measured start.

## Measure two reconnects

Use a locally connected test key. Close application handles first.
Each reconnect gives the host a new attachment. The device keeps its
stored credentials. A key launched with `--export-only` or `--usbredir`
leaves attachment to the external consumer.

### In the desktop

1. Open a running key and select **Tests & recordings**. Choose a
   **Report directory** with **Browse**. Set **Cycles** to `2`,
   **Interval (ms)** to `3000` and **Time limit (seconds)** to `120`.

[![The trial key is connected. The recording directory and two reconnects with a three-second interval are ready.](../images/emulator/recording.png)](../images/emulator/recording.png)

2. Click **Start recording**, then **Run reconnect test**.
   During the pause between reconnects, look for **1 / 2**.
   **Cancel reconnects** ends the series early.

[![One reconnect has completed. Recording remains active and the second reconnect can be cancelled.](../images/emulator/cycle-progress.png)](../images/emulator/cycle-progress.png)

3. Wait for `cycle-finished` and read `completed`. Click the recording
   path to copy it, then choose **Finish recording**. In this run the
   series took 3434 ms including the three-second interval.

[![The reconnect test is idle after two cycles. Finish recording is available again.](../images/emulator/cycles.png)](../images/emulator/cycles.png)

### In a terminal

This separate run records from startup and uses a shorter interval.
Use a fresh output directory and an unused key name.

```sh
cfbk-emu start --name trial --record links
cfbk-emu step trial
cfbk-emu cycle trial --count 2 --interval 500 --timeout 120
cfbk-emu stop-recording trial
cfbk-emu stop trial
cfbk-emu show-report links
```

The interval starts after a successful reconnect. The timeout covers
the whole series, including the waits. We finished recording before
stopping the key, so the final unplug falls outside the measurement.

[![Measured timeline from 379 to 1440 ms. Two reconnects of 315 and 243 ms surround a 502 ms gap.](../images/emulator/reconnect-time.svg)](../images/emulator/reconnect-time.svg)

### Read the timing samples

Open `index.html` in the new run directory. Choose `cycle-ready` in
**All events**, then click **Next**. The second row occurred 1440 ms
into the recording. Its `elapsed_ms` was 243. Those fields measure
different intervals.

[![The second cycle-ready row shows attachment 3 and elapsed_ms 243. The summary counts three connects and two reconnects.](../images/emulator/report.png)](../images/emulator/report.png)

| Field | What it measures | This Native run on macOS |
| --- | --- | --- |
| `stats.connect_ms` | Time to attach, including the first connection if recorded | 3 samples, median 246 ms |
| `stats.disconnect_ms` | Time to unplug | 2 samples, 69 and 71 ms |
| `stats.reconnect_ms` | One disconnect and connect pair, from `cycle` to `cycle-ready` | 2 samples, 315 and 243 ms |
| `cycle-finished.elapsed_ms` | Whole series, including the requested interval and scheduling | 1061 ms |
| `duration_ms` | Recording start through finish | 1449 ms |
| `stats.presence_ms` | First `waiting` or `prompt` through the matching end, including time spent waiting for a person | No samples |

`ms` is elapsed time on the recorder's monotonic clock. The recorder
rounds each elapsed measurement down to whole milliseconds. Subtracting
two row timestamps can differ by a millisecond from `elapsed_ms`.
In each timing group, read `n` before `median`, `p95` and `max`.
With two samples the median is the lower value and p95 is the higher.
Run more iterations before drawing conclusions about latency.

## Read the files

Each recording creates a new child directory. With a single run under
`links` you can pass `links` to the CLI. If you reuse the parent, pass
the specific directory printed by `stop-recording`. You can also point
the tools at its `report.json` or `trace.zip`.

```text
links/
  <run>/
    report.json
    index.html
    trace.zip
```

| File | How to use it |
| --- | --- |
| `report.json` | Parse `build`, `backend`, `transport`, `os`, `arch`, `stats` and `events`. `show-report` recalculates the summary and omits the event array. `show-trace` includes the rows |
| `index.html` | Open the self-contained viewer offline. Filter by event type, cycle or request ID. **Previous**, **Next** and the slider move through the filtered rows. **Before** and **After** show the observed state around the selection |
| `trace.zip` | Contains the same JSON and HTML plus `manifest.json`. Use **Open recording** in the desktop to inspect a directory, JSON file or ZIP read-only |

Wait until recording finishes before copying the files. A recording
can have a directory and an initial report while still active. The
`stopped` row marks the end of the recording even when the owner stays
alive.

### Decide whether the evidence is usable

- Check `complete` and `truncated` separately. `complete:false` can
  mean the recorder is still running or never finished normally.
  Inspect the owner and [recover after an interruption](recovery.md).
- Read `omitted`. A recording holds up to **4096 rows** including the
  terminal row. The viewer warns when events are missing. In the example
  below, 4100 markers produced 4093 retained markers and a gap of seven.
  `follow` refuses a truncated history.
- Check `stats.open_requests` and `unmatched_ends` before using presence
  timings. An unanswered request and an answer whose start predates the
  capture both lack a complete duration.
- Check `stats.first_failure` for a recorded connection, restore,
  reconnect or session failure. It can be `null` when the user denied
  a request or you cancelled a series. Check the actual outcome too.

[![The viewer warns that seven events were omitted. The final stopped row reports gap 7 with no before or after state.](../images/emulator/history-cut.png)](../images/emulator/history-cut.png)

## Stop a series early

In terminal A start a fresh test. The gap between iterations gives
you time to cancel.

```sh
cfbk-emu start --name trial
cfbk-emu record partial --name trial
cfbk-emu cycle trial --count 5 --interval 3000 --timeout 45
```

In terminal B, wait for `status.series.completed` to reach 1, then
request cancellation.

```sh
cfbk-emu status trial
cfbk-emu cancel-cycle trial
```

The original `cycle` command exits nonzero. In this run it stopped after
the first reconnect.

```text
cfbk-emu: "cancelled": "completed 1 of 5 reconnects"
```

Check the owner, finish the recording and inspect it.

```sh
cfbk-emu status trial
cfbk-emu stop-recording trial
cfbk-emu stop trial
cfbk-emu show-report partial
```

Look for `cycle-interrupted`. The count depends on when you cancelled.
Our key was still connected and the report had `complete:true`. Only one
of the five requested reconnects had completed. For `cycle-timeout` or
`cycle-failed`, inspect the last attachment and the failed iteration
before restarting.

## What to keep private

The recorder keeps operation names, status codes, lengths, timing,
identifiers and selected state changes. It drops the raw payloads shown
in the [live inspector](desktop/events.md). The HTML embeds the report,
so review it as carefully as the JSON. Review paths, build details,
request tokens and any separate application logs before sharing excerpts.

Keep snapshots, credentials, profiles with inline PINs and the test
server's database separate. The archive alone cannot recreate an
enrolled key. [Repeat a sign-in from saved state](reproduction.md).
