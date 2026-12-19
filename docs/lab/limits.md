<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Trust boundaries and limitations

Lab is a development environment for disposable keys. Run trusted test
code. Keep real credentials, production disks and physical tokens out of
your test setup.

## Who can see what?

| Location | Access |
|---|---|
| Launcher user | The emulator, private state, input files, control sockets and results |
| Managed guest | Virtual USB devices, guest services and data supplied for this run |
| Test image | Selected interfaces, guest PC/SC socket, image contents and explicit mounts |
| Full device controller | Device operations, panel frames and user input where supported |
| Delegated presence controller | Status, events and presence actions within its advertised capabilities |
| Owner service | Starts local commands and copies state with the owner's permissions |

The guest has no internet route. Install dependencies at image build time.
Lab imports local archives without checking signatures. Choose a trusted
source and record the digest. A VM does not make an untrusted client
safe to run. With `with-key` the command runs with your normal host access,
including other devices the user can see. Select the provided device
explicitly or use a dedicated guest.

## What to keep private

- A store or prepared snapshot contains a copy of the key identity.
  Copying a store duplicates the device from the application's perspective.
- A secrets file, a PIN input file, the panel and controller requests may
  expose test input. Store them outside your project and build context.
- Client output, exported files and error messages may contain values the
  client printed. Review them before sharing. Never archive an entire
  working directory as a CI artifact.
- A private socket directory restricts other users. Processes under the
  same account can still have access. Keep the owner socket out of test
  containers and use the smallest necessary set of actions.

## What a successful run establishes

A verified assertion proves that this client accepted a signature from
the virtual key for its challenge and checked the properties in its test.
An automated touch exercises presence logic. It cannot establish that a
human was present. A display test exercises firmware UI behavior without
the physical trust boundary of a separate device.

Use hardware for electrical timing, physical isolation, production
provisioning or tests of the real sensor. See the [firmware threat
model](../threat-model.md) for hardware assumptions.
