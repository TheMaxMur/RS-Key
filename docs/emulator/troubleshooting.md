<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 cfb-Key contributors -->

# Troubleshoot by symptom

Keep the failing key running while you inspect it. Stopping a temporary
key discards its credentials. If the owner has already gone away,
[check the saved state](recovery.md) before starting a replacement.

| What you see | Where to start |
| --- | --- |
| The shell cannot find the command or the key | [Check the executable and owner](#find-the-running-key) |
| The window shows a key but the application sees nothing | [Find the USB connection](#where-is-the-usb-device) |
| Linux reports a missing library, an attach failure or no OTP device | [Linux](#linux) |
| The Mac has USBIP Client.app but startup fails | [macOS](#macos) |
| Windows cannot find usbip.exe or Python cannot open the key | [Windows](#windows) |
| GetInfo works but PIV has no reader | [Check CCID and reader discovery](#fido-works-but-piv-has-no-reader) |
| A browser offers only local passkeys, times out or leaves you signed out | [Follow the request](#the-browser-cannot-finish-a-sign-in) |
| An input request is stale, a key is busy or a build fails | [Check the owner, build or recording](#other-failures) |

## Find the running key

Run these commands as the account that opened the key, in the same OS.
Use the name from `list` in place of `alice` throughout this page.

```sh
cfbk-emu --version
cfbk-emu doctor
cfbk-emu list
cfbk-emu status alice
```

- **Command missing.** On Linux or macOS run `command -v cfbk-emu`.
  On Windows try `Get-Command cfbk-emu`, then `.\cfbk-emu.exe --version`
  from the extracted folder. If only the full path works, correct
  `PATH` in the shell or service that launches the client.
- **No matching name.** Check the account and `CFBK_EMU_HOME` in both
  terminals. For a private control path, use the [same endpoint](reference/cli.md#select-the-target)
  as the launcher. `list` can also show saved keys that have stopped.
- **The window closed.** If `status` still answers, `cfbk-emu attach alice`
  reopens the desktop on that session. A second `start` creates a
  conflict if the name or store is still in use.

For a short view, save the following as `key_status.py`. It reads
the CLI status without taking control or opening USB. It prints
interface **availability** in place of local paths.

<details id="key-status-py">
<summary><code>key_status.py</code> — summarize the interfaces of one running key</summary>

```python
"""Summarize one running key without printing paths, names or request data."""

import argparse
import json
import subprocess


def summary(status):
    def flag(field):
        value = status[field]
        if type(value) is not bool:
            raise ValueError(field)
        return "yes" if value else "no"

    backend = status["backend"]
    attachment = status["attachment"]
    if backend not in ("native", "picoem") or type(attachment) is not int:
        raise ValueError("unexpected status")
    configured = status["build"]["interfaces"]
    if not isinstance(configured, list):
        raise ValueError("missing interface list")
    interfaces = ", ".join(i for i in ("fido", "ccid", "otp") if i in configured)
    paths = " ".join(f"{key}={'yes' if status[key] else 'no'}" for key in ("hid", "reader", "otp_hid"))
    return "\n".join([
        f"{backend} attachment={attachment} configured={interfaces or 'unknown'}",
        " ".join(f"{key}={flag(key)}" for key in ("host", "listening", "usb", "ready")),
        paths,
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="running key name")
    args = parser.parse_args()
    try:
        data = subprocess.check_output(
            ["cfbk-emu", "status", "--name", args.name], stderr=subprocess.PIPE, timeout=15
        )
        print(summary(json.loads(data)))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        parser.exit(1, "Cannot read key status. Check cfbk-emu list and status locally.\n")
```

</details>

Run `python key_status.py alice` with Python 3. Use `python3` if needed.
Here is a key with HID access and no reader name.

```text
native attachment=1 configured=fido, ccid, otp
host=yes listening=yes usb=yes ready=yes
hid=yes reader=no otp_hid=yes
```

This key is ready for FIDO. It exposes CCID, but the owner has no reader
name. To check a real reply, [prepare Python](integrations.md#prepare-python)
and save [get_info.py](integrations.md#get-info-py) for FIDO or
[select_piv.py](integrations.md#select-piv-py) for PC/SC in the same directory.

## Where is the USB device?

`doctor.host` says whether this installation can find its local USB
client. `status.host` says whether this **running key** manages a local
import. Both answers can be correct when they differ.

[![A listening key can serve a different OS or attach locally. Check usb on an external consumer and ready plus the current interface on a local one.](../images/emulator/diagnose-usb.svg)](../images/emulator/diagnose-usb.svg)

### A marker works but GetInfo fails

Try this with an unused name and no importer. It works even without a
local USB driver. The GetInfo command is expected to fail.

```sh
cfbk-emu start --name demo --export-only
cfbk-emu step demo
python key_status.py demo
python get_info.py demo
cfbk-emu stop demo
```

On Linux, macOS and Windows the marker succeeded. The owner reported
`host=no listening=yes usb=no ready=no`. With the name above the client
prints `demo has no ready local FIDO interface`. The marker travelled over
the control connection. No application had attached to USB.

For a local application, start a fresh test with `cfbk-emu start --name demo`
and run `python get_info.py demo` again. Look for `FIDO_2_1` in the version
list. Stop the test with `cfbk-emu stop demo`. If a VM should own the
device, keep the export and [import it there](external-usb.md). Even
after `usb` turns true, `ready` stays false on the exporter.

### The same key worked a minute ago

For `host=yes listening=yes usb=no` on an intentionally disconnected
key, close the client's old handles. Run the following in the owner's OS.

```sh
cfbk-emu connect alice
cfbk-emu status alice
python get_info.py alice
```

In our Windows 11 run the owner kept the same `session`. The attachment
advanced from 1 to 2. Both client probes worked again. A cached path
can look identical after a reconnect. Open a new handle from the latest
status even in that case.

[![Windows 11. GetInfo finds no local interface after disconnect. After connect the attachment advances to 2, GetInfo returns the versions and PIV SELECT returns 9000.](../images/emulator/windows-reopen.png)](../images/emulator/windows-reopen.png)

If `session` changed, discard the previous cursor and prompt tokens.
For `listening=no`, check [display setup](desktop/input.md#touchscreen)
or a [worker fault](recovery.md#the-worker-stopped) first.

## Linux

### The executable fails before doctor runs

In a Linux ARM64 VM we left the PC/SC runtime library out of the
loader's search path. Even `cfbk-emu --version` exited with code 127.

```text
cfbk-emu: error while loading shared libraries: libpcsclite.so.1: cannot open shared object file: No such file or directory
```

Install the [runtime library for your distribution](install/linux.md#set-up-usbip).
For Debian or Ubuntu use `sudo apt install libpcsclite1`. Run
`cfbk-emu --version` again. Restoring the library let our archive start.
A card application also needs a [PC/SC service and CCID driver](install/linux.md#use-smart-cards).

### The USB/IP client or controller is missing

The diagnostic `install usbip and load vhci_hcd` covers two checks.
Our VM already had a controller. Hiding `usbip` from the launcher's
`PATH` made `doctor.host` false. Restoring the path made it true again.

```sh
command -v usbip
usbip version
test -d /sys/devices/platform/vhci_hcd.0 && echo "VHCI present"
usbip port
```

1. If the first two commands fail, [install the matching client](install/linux.md#set-up-usbip)
   or correct the PATH of the process that starts the key.
2. If the controller is absent, run `sudo modprobe vhci_hcd` on a host
   you administer. Check for `VHCI present` and rerun `cfbk-emu doctor`.
3. If attachment fails with a permission error, check the account's
   [USB/IP permissions](install/linux.md#start-a-key-in-a-terminal).
   Use `--sudo-usbip` only where non-interactive sudo is already configured
   for the client. A successful attach adds a port to `usbip port`.
4. If the port appears but GetInfo cannot open `hid`, check the
   [hidraw access rule](install/linux.md#fix-hid-access) for your USB IDs.
   Reconnect and repeat GetInfo under the application's account.

### GetInfo works but the OTP interface is missing

The [FIDO-only profile](reference/profile.md#expose-only-fido) produced `ready=yes` and
`otp_hid=no`. Its `build.interfaces` contained only `fido`. Installing
a keyboard driver would leave that configuration unchanged.

[![Linux ARM64. The FIDO-only build has no OTP handle. On a separate default key the OTP firmware report reads 5.8.0.](../images/emulator/linux-otp-check.png)](../images/emulator/linux-otp-check.png)

The lower half shows a different temporary key after reconnect. To
check the default interfaces, save [otp_status.py](integrations.md#otp-status-py)
and use a free name on an isolated test host.

```sh
cfbk-emu start --name trial
python key_status.py trial
python otp_status.py trial
cfbk-emu stop trial
```

Expect separate `hid` and `otp_hid` paths and a firmware version.
To keep your custom settings, add `"otp"` to the [interface list](reference/profile.md#expose-only-fido)
in a copy of the profile. Start a new test from that copy. The feature
report works with host keyboard output disabled.

## macOS

### USBIP Client.app is installed but doctor says it is missing

We pointed `CFBK_EMU_MACUSBIP` at the app directory. `doctor` reported
`host: false` and local startup failed with the same diagnostic.

```text
install MacUSBIP or set CFBK_EMU_MACUSBIP to the absolute USBIPMac executable
```

An export-only key still accepted a marker. The missing piece was the
**executable inside the bundle**. For the standard installation, clear
the override and check the default path.

```sh
unset CFBK_EMU_MACUSBIP
test -x "/Applications/USBIP Client.app/Contents/MacOS/USBIPMac" && echo "Client found"
cfbk-emu doctor
```

For an app in your home folder, set the path in the terminal that will
start the owner. Adjust the parent folder if yours is elsewhere.

```sh
export CFBK_EMU_MACUSBIP="$HOME/Applications/USBIP Client.app/Contents/MacOS/USBIPMac"
test -x "$CFBK_EMU_MACUSBIP" && echo "Client found"
cfbk-emu doctor
```

In our custom installation this changed `host` to true. A fresh local
key returned the FIDO versions. Finder does not inherit the terminal's
variable. [Launch the bundle with the same setting](install/macos.md#macusbip-in-another-folder)
if the CLI works and the window still reports **Unavailable**.

### The client starts but the key never appears

If you see `MacUSBIP stopped, check USB permissions`, check
[the client setup](install/macos.md#install-macusbip) and any pending
macOS approval. Compare [System Information and IORegistry](install/macos.md#find-the-key-in-macos)
before and after starting a test key. If the USB entry appears, check
the selected interface. Use the HID identifier from `status` when opening
the FIDO device. The parent USB device has its own ID.

## Windows

### PowerShell cannot find usbip.exe

On Windows 11 the first check below returned `False`. The next one
returned `True`, and the installed client reported `0.9.8.1`.

```powershell
[bool](Get-Command usbip.exe -ErrorAction SilentlyContinue)
$usbip = "$env:ProgramFiles\USBip\usbip.exe"
Test-Path $usbip
& $usbip --version
& $usbip port
```

The emulator uses that installation path directly. An empty port list
before startup is normal. If the file is absent, check the
[usbip-win2 installation](install/windows.md#install-usbip-win2).
`usbipd-win` serves a different purpose. A Linux executable running
inside [WSL2](compatibility.md#wsl2-export) uses Linux USB support.

### The key is ready but the Python example fails

Our Windows session had two Python installations. The first could
import `smartcard` but `get_info.py` stopped at
`ModuleNotFoundError: No module named 'fido2'`. The virtual environment
could import `fido2` but lacked `smartcard`. Both errors occurred
before the script read the device.

Check the interpreter that launches the failing script.

```powershell
python -c "import sys; print(sys.executable)"
python -m pip show fido2 pyscard
```

We ran each probe with the interpreter that already had its module.
To put both clients in one [test environment](integrations.md#prepare-python),
use its executable for installation and for both requests. Start a test
key with `--wait-pcsc` first.

```powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m pip install "fido2>=2,<3" pyscard
& $py get_info.py alice
& $py select_piv.py alice
```

If the imports succeed but Windows denies direct HID access, check
[which API the application uses](install/windows.md#use-the-key-with-windows-applications).
Our direct HID checks ran in an administrator session. Test a browser
in its normal desktop session through Windows WebAuthn.

### Windows reports that the device identity is already present

Two differently named keys can have the same VID, PID and USB serial.
Compare `cfbk-emu list` with the [present devices](install/windows.md#find-the-key-in-windows)
and the output of `& "$env:ProgramFiles\USBip\usbip.exe" port`. If you
just stopped a key, wait for its entries to disappear before starting
the replacement. For two independent Native keys, give each a distinct
[USB serial](reference/profile.md#tell-the-identifiers-apart). Picoem
uses the serial from its firmware. Attach conflicting copies one at a time.

### The launcher times out or the script hangs

Run `cfbk-emu list` in a second PowerShell session under the same account.
If the owner answers `cfbk-emu status alice`, inspect that session before
trying another launch.

- **Device Manager already shows the key.** Check [the matching Plug and Play entries](install/windows.md#find-the-key-in-windows).
  In one desktop test, discovery took about 189 seconds. After confirming
  the earlier attempts had exited, we used `cfbk-emu start --name alice --timeout 360`.
  [Check cleanup separately](compatibility.md#windows-11-x64).
- **Python is still waiting for captured output.** In an SSH run, the
  key answered status while the parent waited for EOF. Sending launch
  output to `subprocess.DEVNULL` and reading `status` separately worked.
  See [the working example](reproduction.md#check-replay-py).
- **Access is denied even on an export.** Inspect `$env:TEMP\cfbk-emu` and
  the library under the same account as the owner. For a disposable test
  try a fresh child path as described [below](#other-failures).

## FIDO works but PIV has no reader

On the default Native key all three systems passed GetInfo but
`select_piv.py` printed `alice needs a local reader. Start with --wait-pcsc`.
The helper looks up the reader selected by the owner. By default the
owner watches only the two HID paths on this configuration.

[![macOS with MacUSBIP. With CCID configured, the first run shows reader=no. A separate launch with --wait-pcsc gets reader=yes and PIV SELECT 9000.](../images/emulator/mac-pcsc-check.png)](../images/emulator/mac-pcsc-check.png)

First read `build.interfaces` in `cfbk-emu status alice`. If `ccid` is
absent, enabling the wait alone fails with `--wait-pcsc needs CCID`.
We reproduced this with the FIDO-only profile on Linux and macOS.

Close the test client. For a **disposable** default key, stop that
trial and start another with reader discovery. If you need a saved key's
existing data, reopen it by [saved name](reference/cli.md#select-the-target).

```sh
cfbk-emu stop alice
cfbk-emu start --name alice --wait-pcsc
python select_piv.py alice
```

Look for `PIV SELECT: 9000`. Close the probe and stop the trial when
finished. If startup stalls while waiting for the reader, check the OS.

| OS | Next check |
| --- | --- |
| [Linux](install/linux.md#use-smart-cards) | Check `pcscd` and whether libccid recognizes the configured VID and PID. The default is `1209:f1d2`. |
| [macOS](install/macos.md#use-smart-cards) | If the owner reports ambiguous new readers, let other imports finish. Test one virtual CCID key at a time. |
| [Windows](install/windows.md#use-smart-cards) | Run `Get-Service SCardSvr` during the test and check for the matching smart card reader in Device Manager. |

If a reader exists but selection fails, close other clients holding
the card. Reopen the current reader and check the [APDU response](desktop/exchanges.md#ccid-and-card-applications).
If both FIDO and the reader disappear together, [check the attachment](#the-same-key-worked-a-minute-ago)
before changing the driver.

## The browser cannot finish a sign-in

Open [Events](desktop/events.md) before trying again. Clear the filters.
Use one attempt on the [sample site](first-key.md) to separate browser
selection from application policy.

| Last thing you saw | What to try and verify |
| --- | --- |
| Only platform passkeys | Choose [the external security key](first-key.md#recognize-the-browser-prompt). Check the site's origin, the RP ID and `hid`. Look for a new `GetAssertion` on this key. |
| Requests arrive but no touch appears | Run `cfbk-emu prompt alice`. Check automatic input and [the actual button image](backends.md#check-a-button-build-before-testing-refusal). Some preliminary requests finish without a prompt. |
| A prompt times out | Check `actions`, `controller` and any automatic delay. On a [display](desktop/input.md#touchscreen), wake and unlock it, then hold for the required duration. Start a fresh operation after expiry. |
| `stale` or `busy` | Discard an expired request. Check the current session, attachment and [input owner](desktop/handoff.md). Answer only the new prompt you inspected. |
| CTAP returned `00` but the site stayed signed out | Pair the reply with the right request number. Check the challenge, credential public key and [signed UP and UV flags](verification.md) at the server. A restored key needs the [matching server registration](reproduction.md#prepare-a-registered-key). |

## Other failures

| Symptom | Action and result to check |
| --- | --- |
| A saved key is busy or reserved | Find the [existing owner](recovery.md#the-key-is-in-use). Wait for it to release the store. Leave locks intact. |
| `fault` or `interrupted` | [Preserve the state](recovery.md) before restarting a worker or reopening a saved key. Verify the original ID after recovery. |
| The library fails its privacy check | Use a fresh, unused child path for `CFBK_EMU_HOME` and let the emulator create it. Check ownership and mode `0700` on Unix. On Windows inspect `icacls $env:CFBK_EMU_HOME`. Access should be limited to the user, SYSTEM and administrators. Switch back to the original library to find existing keys. |
| Native works but the Picoem image is missing | Check `picoem`, `display_image` and `bootrom` in `doctor`. [Check the packaged assets](install/source.md#include-picoem) for the board you selected. |
| Old source, wrong features or build | Run `cfbk-emu doctor --build` with the same backend, profile and source. Compare the [resolved revision and build ID](builds.md#pin-the-result) with the running key. |
| Cache validation fails or disk is full | Run `cfbk-emu cache info BUILD_ID` and check space in both the cache and temporary directory. `cfbk-emu cache clean` previews cleanup. Keep saved and active builds, then [rebuild from the same source](builds.md#diagnose-a-failed-build) in a fresh cache. |
| A trace is incomplete | Check [`complete`, `truncated` and `omitted`](recordings.md#decide-whether-the-evidence-is-usable). Keep the first attempt and record a new run separately. |

If you need help, keep the exact failing command, its exit code and
the first symptom. [Review what to share](limits.md#protect-test-data)
before copying a log or screenshot.
