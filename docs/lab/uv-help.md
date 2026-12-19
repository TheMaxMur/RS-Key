<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# When a touch or PIN appears to do nothing

Check what the client requested first. A normal registration on the
standard key may finish without a visible prompt. Try [manual presence](presence.md)
to see the button path or [the display tutorial](sign-in.md) for built-in
verification.

## No prompt

1. Read `device capabilities` on the owner's control socket. An
   automatic button has no pending manual action. A touch-only endpoint
   cannot inspect a screen.
2. On a display, wait for the sensor to become ready. A custom build can
   offer only raw panel control. The window can show a screen that Lab
   cannot classify.
3. Read `device prompt` without a kind filter. A client may replace the
   first-run selection with a host access request. Waiting only for a
   PIN can hide a required confirmation.
4. Check whether the client already exited. A missing dependency or
   unsupported operation can end a test before it requests input.

## Input arrived but the test failed

| Symptom | Next step |
|---|---|
| `busy` | Check whether a window or another controller owns input. Release that owner before taking over. |
| `stale` | Fetch the current request. Check the session, attachment, screen purpose and client operation before acting. |
| Delivery succeeded but the key still waits | Look for a new purpose or confirmation. A hold uses device time. Avoid issuing the same answer twice. |
| Local unlock succeeded but the RP requires UV | Unlock affects device menus. Check the FIDO verification path and require the signed UV flag. |
| Client asks for a PIN on stdin | The client selected Client PIN. Guest `exec` has no interactive stdin. Choose a client with an appropriate test input mechanism or use a screen flow. |
| The profile applied but verification failed | Compare the requested purpose with the profile field. A device PIN, a FIDO PIN and a card PIN can be different. |

An interrupted input can already have reached the device. Stop and
inspect the result before attempting another operation. Use independent
copies of [prepared state](prepare.md) for tests of different outcomes.
Keep input, logs and captured frames private. The [verification guide](verification.md)
explains what evidence a successful test needs.
