<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Register and sign in locally

Register Alice on a local site, sign in, refuse a second attempt and
try again. The site verifies the signature in each successful sign-in.

**Already connected a key during installation?** Keep it running.
Use a Native button key with manual confirmation for this exercise.
If you have no key yet, [open one](#open-a-key) before clicking
**Register**. Disconnect physical security keys and use one test tab.
Without a USB client you can [check the export](#without-a-usb-driver).

## Start the sample site

Save [site.py](examples/site.py) and [site.html](examples/site.html)
in the same directory with **Save link as**. Keep the filenames.
If you have a checkout, open `docs/emulator/examples` instead.

The server needs Python 3 and `python-fido2` 2.x. Run these commands
in the directory containing both files.

**Linux and macOS**

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install "fido2>=2,<3"
python site.py
```

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install "fido2>=2,<3"
python site.py
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in
place of `python` on the last two lines. In the repository's Nix
development shell, run `python site.py` directly.
Whichever method you use, leave that terminal open. Expect this line.

```text
http://localhost:8765 UV discouraged
```

Open [http://localhost:8765](http://localhost:8765) in a browser with
WebAuthn JSON support. The page should say **Alice · no key · signed out**.
Use the exact hostname and port. The server checks the origin, so opening
`site.html` directly or substituting `127.0.0.1` will fail.

## Open a key

Choose one method. A browser needs the
[USB client for your OS](overview.md#start-here). If you already see
**Connected**, [continue to registration](#recognize-the-browser-prompt).

### In the desktop app

1. Open `rsk-emu` and click **Check USB client**.
2. Click **New key**. Give the key an unused name such as `alice`.
   Select **Native** and leave **Touchscreen board**, **Keep in library
   after stopping**, **Confirm presence automatically** and **Export only**
   unchecked.
3. Click **Start key**. Wait for **Connected** and **USB/IP attached**.

[![New key in an empty library with Native and manual presence selected](../images/emulator/mac-start.png)](../images/emulator/mac-start.png)

The site's account is always Alice. The name in the emulator identifies
the device. If yours is `default`, use `default` in place of `alice` in
every command below. You can use the desktop throughout.

### In a second terminal

Run `rsk-emu doctor` and check for `"host":true`. If it is false,
read `diagnosis` and finish [USB setup](overview.md#start-here).

```sh
rsk-emu start --name alice
rsk-emu status alice
```

Look for `"ready":true` and a value for `hid`. If the key is missing,
[check local attachment](troubleshooting.md). On Linux you may need
[`--sudo-usbip`](install/linux.md#set-up-usbip) on the start command.
To follow the same key in the window, run `rsk-emu attach alice` in
another terminal.

## Recognize the browser prompt

Click **Register**. If the browser offers a choice, pick **Security key**
or **USB security key**. Choosing a phone or a system passkey sends the
request elsewhere.

[![Chrome for Testing on Linux asking for a security key for localhost](../images/emulator/chooser.png)](../images/emulator/chooser.png)

The browser can show this dialog before it finds a device. Switch to
the emulator and look for **User presence requested**. Under **Events**,
open `MakeCredential` and check that the relying party is `localhost`.
`GetInfo` alone means the browser has queried the key's capabilities.

[![The selected key alice shows MakeCredential followed by a prompt, with Deny and Confirm above the workspace](../images/emulator/workspace.png)](../images/emulator/workspace.png)

This capture uses [a library with two keys](../images/emulator/new.png).
Only [the connected key](../images/emulator/connected.png), `alice`,
receives the browser request. The idle export `observer` illustrates
[working with two keys](desktop/workspace.md#work-with-two-keys).
You only need one for this exercise.

## Exercise both outcomes

### Finish registration

Click **Confirm** in the emulator **or** use the following commands
to inspect and answer the pending prompt from the terminal.

```sh
rsk-emu prompt alice
rsk-emu touch alice
```

When the site says **registered · signed out**, the server has stored
the public key. **Sign in** is now available. Keep the virtual key running.

[![Alice has registered a key and can now choose Sign in](../images/emulator/registered.png)](../images/emulator/registered.png)

### Sign in

Click **Sign in** and confirm the new request. The browser asks for
`GetAssertion`. The key signs a response to a fresh challenge and the
server verifies it against the public key from registration.

[![The server reports Signature verified and Alice is signed in](../images/emulator/success.png)](../images/emulator/success.png)

Look for **Signature verified** and **signed in**. **UP true** means the
key reported user presence. The default exercise allows **UV false**.
To require a PIN or on-device verification, follow
[PINs and verification](verification.md).

### Refuse a sign-in and retry

1. Choose **Sign out**, then **Sign in**. Wait for a fresh prompt.
2. Click **Deny** on the Native key or run `rsk-emu deny alice`.
3. In [Events](desktop/events.md) or `rsk-emu inspect alice`, find the
   `denied` event and the `GetAssertion` reply with **Operation denied**
   (`0x27`).
4. If the browser keeps looking for another key, dismiss its chooser
   and click **Cancel** on the site. Alice should still be **registered**
   and **signed out**.

[![After denial and cancellation the registration remains and the site shows signed out](../images/emulator/denied.png)](../images/emulator/denied.png)

**Operation failed or cancelled** also appears if you cancel in the
browser before the key answers. The event and reply in step 3 tell you
the key refused the request. Click **Sign in** again and confirm.
You should get **Signature verified** without registering again.

## If you get stuck

| What you see | Next step |
| --- | --- |
| The server cannot bind port 8765 | Check for a copy already running. All tabs share one registration and one pending operation. |
| No prompt and no `MakeCredential` | Check the selected authenticator and [try GetInfo](integrations.md#read-fido-capabilities) under the same account. |
| Registration succeeds without a touch | Check automatic confirmation and [the firmware build](backends.md#check-a-button-build-before-testing-refusal). |
| The site remembers Alice but the key was stopped | A new temporary key has different credentials. Click **Reset** on the site and register the new key. |

## Finish or keep the registration

To continue with the [SDK](sdk/python.md), sign out and leave both
the server and the key running. To reuse a key after stopping it, choose
[Keep in library](library.md) when you first create it.

To finish, click **Reset** on the site. This forgets the registration
on the server. Click **Actions → Stop** in the emulator or run
`rsk-emu stop alice`. Stopping a temporary key discards its credentials.
Closing the window leaves the key running. Press Ctrl+C in the site
terminal to stop the server and clear its in-memory account.

## Without a USB driver

You can check that the emulator is running before installing the USB
client. Use a separate temporary key.

```sh
rsk-emu start --export-only --name trial
rsk-emu status trial
rsk-emu stop trial
```

Before import, `listening` is true and `usb` is false. A local browser
has no HID interface for this export. To use it elsewhere,
[attach an external host](external-usb.md). To use your own project on
this machine, install the host client and [run an existing test](existing-tests.md).
