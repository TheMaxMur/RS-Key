<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Run with Docker alone

You need Docker and two local images. The Lab **runtime** launches the
VM. Your **client image** supplies the test and its dependencies. The
inner guest needs neither Docker nor a mounted Docker socket.

The next two sections use Bash or Zsh. On Windows, jump to the
[PowerShell instructions](#windows-and-docker-desktop).

## Prepare the client archive

Use the [two-file project](project.md). In the project directory on the
host, build your client and download the runtime before going offline.

```sh
docker build -t my-fido .
docker pull ghcr.io/themaxmur/rs-key-lab
docker save -o tests.tar my-fido
mkdir -m 700 reports
```

## Start Lab

```sh
docker run --rm --network none --cap-drop=ALL \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/tests.tar:/tests.tar:ro" \
  -v "$PWD/reports:/reports" \
  ghcr.io/themaxmur/rs-key-lab \
  --results /reports run --docker-archive /tests.tar
```

After `Verified assertion`, check the session from the host.

```sh
cat reports/native/session.json
cat reports/native/1/stdout
```

Look for `"kind": "client"` and `"status": 0`. Use a fresh output directory
for the next run. Add `--backend both` before `--results` to run the same
archive on two devices. The second report is under `reports/picoem/`.

## Why the archive?

Docker on your host knows the local tag `my-fido`. The isolated runtime
has no access to the host daemon. Saving the image produces an ordinary
file that the runtime can read. The Nix launcher does this step for you
when you pass an image name.

| What you have | Argument inside the runtime |
|---|---|
| Archive made with `docker save` | `run --docker-archive /tests.tar` |
| An OCI image archive mounted at the same path | `run --oci /tests.tar` |
| Standalone guest Python source | `exec -- python3 -c "$(cat check.py)"`, expanded by the host shell |

`docker export` produces a container filesystem, which lacks the image
metadata needed here. If the guest reports an architecture mismatch,
check `docker image inspect my-fido` against the runtime's `version`.

For a configured key, [prepare and restore a Docker snapshot](docker-profiles.md).
It keeps private preparation inputs separate from the test image.

## Windows and Docker Desktop

Use [Docker Desktop in Linux container mode](https://docs.docker.com/desktop/features/wsl/).
You can run these commands directly in PowerShell. A separate Linux
runner is unnecessary for a managed guest. The example uses Docker
Desktop with the WSL 2 backend. The Windows host path still needs
end-to-end testing.

### Check the engine

```powershell
docker info --format '{{.OSType}}'
docker run --rm ghcr.io/themaxmur/rs-key-lab doctor
docker run --rm -it ghcr.io/themaxmur/rs-key-lab
```

The first command should print `linux`. If it prints `windows`, switch
Docker Desktop to Linux containers. The last command opens the guest.
Try the [GetInfo example](quickstart.md#try-the-key) there, then type
`exit` to return to PowerShell. The key is visible inside the guest.
Windows applications on the desktop will not see a newly plugged-in key.

### Run your own test image

Start in the directory with [check.py and its Dockerfile](project.md).
Build the Linux image and save it locally. Use an empty `reports`
directory. Docker Desktop needs access to these host paths.

```powershell
docker build -t my-fido .
docker save -o tests.tar my-fido
New-Item -ItemType Directory -Path reports
```

The archive is read-only. The results directory is writable. The
backtick at each line end continues the same PowerShell command.

```powershell
docker run --rm --network none --cap-drop=ALL `
  --mount "type=bind,src=$PWD\tests.tar,dst=/tests.tar,readonly" `
  --mount "type=bind,src=$PWD\reports,dst=/reports" `
  ghcr.io/themaxmur/rs-key-lab `
  --results /reports run --docker-archive /tests.tar
```

```powershell
$LASTEXITCODE
Get-Content .\reports\native\session.json
Get-Content .\reports\native\1\stdout
```

Expect exit zero, a successful session and `Verified assertion`.
For another run choose a new output directory. Add `--backend picoem`
before `--results` to switch emulators. Both USB transports stay inside
the Linux runtime. No Windows USB/IP driver is required for this route.

A [Windows guest in your own QEMU](external.md#choose-a-guest-os)
is a different setup. Use that route to exercise a Windows client
and Windows drivers. See [platform support](compatibility.md) for
the SDK, desktop window and host attachment.

## How Lab imports an image

Lab receives the saved image through a read-only share. An isolated
writable copy allows an image to run without modifying its source.
The test can write reports under `/artifacts` when you request `--out`.

```mermaid
flowchart TB
    A["Host image or local archive"] --> B["Read-only VM share"]
    subgraph Guest["Disposable Linux guest"]
      B --> C["skopeo imports the image"]
      C --> D["umoci unpacks a writable copy"]
      D --> E["crun starts your application"]
      F["Virtual USB interfaces"] <--> E
      E --> G["/artifacts"]
    end
    G --> H["Host output after shutdown"]
```

The guest runs the image with `crun`. Docker stays on the workstation.
After shutdown the launcher copies the requested output back to the
host. See [files and mounts](files.md) for the paths in each environment.

## macOS and the window

On a Mac, the Nix wrapper exports image names, translates explicitly
supplied host paths to mounts and starts the runtime. With `--ui` the
window stays on the Mac. A separate Docker process relays control messages.
Running the outer image directly does not install a desktop window.
Use the [UI package](install.md#nix-launcher) to follow [the screen
walkthrough](sign-in.md).
