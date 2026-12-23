<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Register and sign in locally

You need a [host USB client](overview.md#start-here), a browser with the
WebAuthn JSON methods and a free port 8765. Unplug physical authenticators.
Keep one virtual key connected. This exercise uses the Native button so
you can explicitly decline a request.

## Start the sample site

Save [site.py](examples/site.py) and [site.html](examples/site.html) (use **Save link as**)
together, or use `docs/emulator/examples` in the checkout. In that
directory run the following in a fresh Python environment.

```sh
python -m pip install "fido2>=2,<3"
python site.py
```

In the repository's Nix shell the dependency is already installed.
Open [localhost on port 8765](http://localhost:8765). Keep the hostname
`localhost`. The server checks the exact origin. It keeps one test
registration and one sign-in flag in memory, shared by all tabs. Use one
tab. This is a local demonstration with no production session management.

## Open a key

**From the desktop** run `rsk-emu`. Click **Check USB client**, then
**New key**. Leave **Native** selected and **Keep in library** unchecked.
Leave automatic confirmation off. Choose **Start key** and wait for
**Connected**.

[![New key form with Native selected and the touchscreen and automatic confirmation unchecked](../images/emulator/new.png)](../images/emulator/new.png)

The initial form creates a temporary button key. For repeated runs,
enable **Keep in library** and name it `alice`. Here is the connected
state with that saved key selected. The additional export is idle.

[![Alice connected on Native with USB/IP attached and no prompt pending](../images/emulator/connected.png)](../images/emulator/connected.png)

**From a second terminal** you can do the same without opening the window.
Use just one of these two routes.

```sh
rsk-emu doctor
rsk-emu start --name alice
rsk-emu status alice
```

Look for `"ready":true` and a FIDO `hid` value. Run `rsk-emu attach alice`
from another terminal if you want to see the same key in the window.

## Exercise both outcomes

1. Choose **Register** on the sample site. If the browser offers a
   phone or a system passkey, choose **Security key** or **USB security key**.
   Check for `MakeCredential` and `localhost` in [Events](desktop/events.md).
2. Click **Confirm** or run `rsk-emu touch alice` when the key asks.
   Alice is now registered and still signed out.
3. Choose **Sign in**, approve the new request and look for **Signature
   verified** and **signed in**. The server checked the assertion using
   the public key from registration. **UP true** means presence. This
   example allows **UV false**.
4. Choose **Sign out**, then **Sign in** again. At the pending request,
   choose **Deny** or run `rsk-emu deny alice`. Dismiss any browser retry
   prompt. If Chrome keeps waiting after the key reports the refusal,
   close its chooser and use **Cancel** on the page. Check for **signed out**.
   Confirm the refusal in Events. Browser cancellation can look the same
   on the page.
5. Sign in once more and confirm the new request. If the browser never
   sends it, [check the HID path](troubleshooting.md).

[![Local test page remains signed out after the denied request is cancelled](../images/emulator/denied.png)](../images/emulator/denied.png)

[![The next sign-in verifies a signature for Alice on localhost](../images/emulator/success.png)](../images/emulator/success.png)

**Reset** forgets Alice on the server. Stop the key with **Actions → Stop**
or `rsk-emu stop alice`. Closing the window alone keeps the key running.
Stop the site with Ctrl+C. To keep a registration, use a
[saved key](snapshots.md) from the start and leave the site running.

## Without a USB driver

```sh
rsk-emu start --export-only --name trial
rsk-emu status trial
rsk-emu stop trial
```

Expect `listening` to be true and `usb` to be false before import.
Your browser has no local HID to select. [Attach a USB consumer](external-usb.md)
or [try the SDK](sdk/python.md) while the key waits.
