# Linux host setup

The board enumerates as a composite **FIDO HID + CCID** device. By default it
uses the project's own cfb-Key USB identity `0x1209:0xF1D2` (pid.codes), with the
PC/SC reader name containing `cfb-Key`. The opt-in `VIDPID=Yubikey5` interop build
instead presents the YubiKey identity `0x1050:0x0407` (other presets:
[build.md](build.md)). The two transports have different host requirements on
Linux:

| Transport | Used by | Out of the box? |
|---|---|---|
| **FIDO HID** (`0xF1D0`) | WebAuthn, `ssh ed25519-sk`, `fido2-token`, python-fido2 | yes, once the yubico udev rules grant your user access to the hidraw node |
| **CCID** (PC/SC) | OpenPGP, PIV, OATH, Yubico-OTP, `gpg --card-status` (`ykman` only on the opt-in `VIDPID=Yubikey5` build) | needs `pcscd` running **and** a polkit rule to use it as a non-root / SSH-session user |

```mermaid
flowchart TD
    a["FIDO HID<br/>WebAuthn · ssh-sk · fido2-token"] --> b["hidraw + yubico udev rules<br/>(usually works out of the box)"]
    c["CCID (PC/SC)<br/>ykman · gpg · OpenPGP / PIV / OATH"] --> d["pcscd + polkit rule<br/>(+ disable-ccid for gpg)<br/>— needs both pieces"]
```

FIDO generally works after installing the standard yubico udev rules. CCID needs
three more pieces: the **CCID driver's reader list** must contain this device's
USB id at all (next section — on the default identity it does not, and that alone
hides every applet), a **polkit rule** (so a non-root user, including one over
SSH, may talk to `pcscd`), and, if you also use GnuPG, **`disable-ccid`** in
`scdaemon.conf` so `gpg`'s `scdaemon` goes through `pcscd` instead of grabbing
the raw CCID interface and locking out `ykman`/`pcsc-tools`.

> Verified on a **NixOS 25.11** host (kernel 6.18.x): FIDO `getInfo` works as a
> plain user over SSH once the udev rule below is in place, and `gpg
> --card-status` works with `disable-ccid`. `ykman info` works the same way on
> the opt-in `VIDPID=Yubikey5` build (it gates on the `Yubico YubiKey` reader
> name, which the default cfb-Key build does not present).

Replace `youruser` with your login name throughout.

## The CCID driver's reader list (default identity only)

**Read this first if the applets are missing.** `pcscd` does not drive readers
itself — the **ccid** driver does, and it binds only USB ids that appear in its
own reader list (`supported_readers.txt`, compiled into
`ifd-ccid.bundle/Contents/Info.plist`). The default cfb-Key identity
`0x1209:0xF1D2` is **not** in that list, so the CCID interface is skipped
**silently**: FIDO keeps working, `pcsc_scan` shows nothing, and OpenPGP, PIV,
OATH and Yubico-OTP all look absent rather than broken. No polkit or udev change
fixes this — those govern access to a reader the driver never claimed.

[pid.codes allocated `1209:F1D2` to cfb-Key](https://pid.codes/1209/F1D2/).
The upstream ccid submission is still pending; allocation alone does not add a
reader to an installed driver. Older firmware uses `1209:0001`, the shared test
PID. The opt-in overlay below keeps that id for existing keys as well; it must
not be submitted upstream because it also matches unrelated prototypes.

Until then, pick one:

- **Build the interop identity** — `VIDPID=Yubikey5` ([build.md](build.md))
  presents `0x1050:0x0407`, which is already in the driver's list, and the stock
  yubico udev rules cover it too. Nothing to patch; this is why the applets work
  out of the box on that build.
- **Apply this flake's ccid overlay** ([NixOS](#nixos-declarative)) — the same
  driver with the allocated id and the legacy test id in its reader list;
  the build checks both entries in the generated bundle.
- **Add the id to your local ccid driver.** Building from source, a one-line
  addition to `supported_readers.txt` before the build; on an FHS distro,
  edit `/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist`, which holds
  `ifdVendorID`, `ifdProductID` and `ifdFriendlyName` as three **parallel** arrays
  — add one entry to each, at the same position, or the mapping shifts. Restart
  `pcscd` and re-plug.

Both routes are user reports rather than something CI covers: the source-patch
route in [#67](https://github.com/cofob/cfb-Key/issues/67), the `Info.plist`
route in [discussion #58](https://github.com/cofob/cfb-Key/discussions/58).

## NixOS (declarative)

Add to your `configuration.nix`:

```nix
{ pkgs, ... }:
{
  # PC/SC daemon for the CCID applets (OpenPGP / PIV / OATH / OTP).
  services.pcscd.enable = true;

  # udev rules that grant access to the FIDO hidraw node. The stock yubico
  # rules match VID 0x1050 only, so the default cfb-Key identity (0x1209) needs
  # its own rule; build VIDPID=Yubikey5 instead if you want to reuse the stock
  # yubico rules unchanged.
  services.udev.packages = [
    pkgs.yubikey-personalization
    pkgs.libfido2
  ];
  services.udev.extraRules = ''
    # cfb-Key allocated identity (pid.codes 0x1209:0xF1D2).
    SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", TAG+="uaccess"
    SUBSYSTEM=="usb", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", TAG+="uaccess"
    # Compatibility with older cfb-Key firmware using the shared test PID.
    SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001", TAG+="uaccess"
    SUBSYSTEM=="usb", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001", TAG+="uaccess"
  '';

  # Let a non-root user (e.g. over SSH) talk to pcscd. Without this, CCID works
  # only as root and `ykman`/`gpg --card-status` fail from an SSH session.
  security.polkit.extraConfig = ''
    polkit.addRule(function(action, subject) {
      if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
           action.id == "org.debian.pcsc-lite.access_card") &&
          subject.user == "youruser") {
        return polkit.Result.YES;
      }
    });
  '';

  # Optional: the host tools (ykman, gpg, openssh with FIDO support).
  environment.systemPackages = with pkgs; [
    yubikey-manager   # ykman
    libfido2          # fido2-token, fido2-assert
    opensc            # opensc-tool -l, pkcs11
    pcsctools         # pcsc_scan
  ];
}
```

`nixos-rebuild switch`, then re-plug the board (or restart `pcscd`).

On the **default identity** that is not yet enough — the ccid driver still has to
know the id (see above). This flake carries an overlay for it; add the repo as an
input of your system flake and apply it:

```nix
# flake.nix: inputs.cfb-key.url = "github:cofob/cfb-Key";
{
  nixpkgs.overlays = [ inputs.cfb-key.overlays.ccid-cfb-key ];
}
```

The overlay replaces `pkgs.ccid`, which is exactly what the `pcscd` module puts in
its plugin list, so there is nothing else to set. If you would rather not override
the attribute for the whole system, name the package instead — with `lib.mkForce`,
because the module contributes its own `[ pkgs.ccid ]` and two ccid bundles collide
in the plugin `buildEnv`:

```nix
services.pcscd.plugins = lib.mkForce [
  inputs.cfb-key.packages.${pkgs.system}.ccid-cfb-key
];
```

## Generic Linux (Debian / Ubuntu / Fedora / Arch)

1. **Install the stack.** Package names vary by distro:
   - Debian/Ubuntu: `pcscd pcsc-tools libfido2-1 yubikey-manager opensc`
   - Fedora: `pcsc-lite pcsc-tools libfido2 yubikey-manager opensc`
   - Arch: `pcsclite ccid yubikey-manager libfido2 opensc`

2. **Enable pcscd:** `sudo systemctl enable --now pcscd.socket`

3. **udev rules.** The stock yubico rules that ship with `libfido2` /
   `yubikey-personalization` / `libu2f-host` match VID `0x1050` only, so they do
   **not** cover the default cfb-Key identity (`0x1209`). Add your own rule.
   Create `/etc/udev/rules.d/70-cfbk.rules`:

   ```udev
   # cfb-Key allocated identity (pid.codes 0x1209:0xF1D2).
   SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", TAG+="uaccess", GROUP="plugdev", MODE="0660"
   SUBSYSTEM=="usb", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="f1d2", TAG+="uaccess", GROUP="plugdev", MODE="0660"
   # Compatibility with older cfb-Key firmware using the shared test PID.
   SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001", TAG+="uaccess", GROUP="plugdev", MODE="0660"
   SUBSYSTEM=="usb", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001", TAG+="uaccess", GROUP="plugdev", MODE="0660"
   ```

   Then `sudo udevadm control --reload && sudo udevadm trigger` and re-plug.
   (Alternatively, build `VIDPID=Yubikey5` to reuse the stock yubico rules
   unchanged.) If your user still can't open the device, confirm you're in the
   right group (`plugdev` on Debian/Ubuntu).

4. **polkit rule** for non-root pcscd access. Create
   `/etc/polkit-1/rules.d/41-pcsc-cfbk.rules`:

   ```javascript
   polkit.addRule(function(action, subject) {
     if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
          action.id == "org.debian.pcsc-lite.access_card") &&
         subject.user == "youruser") {
       return polkit.Result.YES;
     }
   });
   ```

   (Use `subject.isInGroup("plugdev")` instead of `subject.user == …` to grant
   a whole group.) Restart polkit/pcscd or re-plug afterwards.

## GnuPG (`gpg --card-status`, OpenPGP)

`scdaemon` defaults to grabbing the CCID interface directly, which fights
`pcscd` and locks out `ykman`/`pcsc_scan`. Route it through `pcscd` instead by
adding to `~/.gnupg/scdaemon.conf`:

```
disable-ccid
pcsc-shared
```

Then reload it: `gpgconf --kill scdaemon`. After this, `gpg --card-status` and
`pcsc_scan` (and `ykman`, on the opt-in `VIDPID=Yubikey5` build) coexist (they
share the one reader through `pcscd`).

## FIDO / SSH (`ed25519-sk`)

Once the udev rules are in place, OpenSSH with libfido2 support works directly.
No pcscd involved (FIDO is HID, not CCID):

```sh
ssh-keygen -t ed25519-sk -f ~/.ssh/id_ed25519_sk   # enroll (touch + PIN)
ssh -i ~/.ssh/id_ed25519_sk youruser@host          # login (one touch)
```

The key file is a handle, copyable between machines. Use lowercase `-i` (not
`-I`, which is PKCS#11). Most distro OpenSSH builds already link libfido2; if
`ssh-keygen` reports "no FIDO SecurityKeyProvider", install `libfido2` and point
`SSH_SK_PROVIDER` / `SecurityKeyProvider` at `libsk-libfido2.so`.

## Going further (NixOS quality-of-life)

The FIDO-based YubiKey-on-NixOS recipes (PAM U2F for `sudo`/login, LUKS
FIDO2 unlock, gpg-agent SSH) bind the FIDO HID usage page (or the OpenPGP
card via PC/SC), not the VID/PID, so they apply to the default cfb-Key build
unchanged. (Recipes that gate on `ykman` or the `Yubico YubiKey` reader name
need the opt-in `VIDPID=Yubikey5` build.) A good walkthrough:
[Improving QoL on NixOS with a YubiKey](https://unmovedcentre.com/posts/improving-qol-on-nixos-with-yubikey/).
Substitute this device wherever it says YubiKey.

## Troubleshooting

- **`pcsc_scan` (or `ykman`, on the `VIDPID=Yubikey5` build) says no reader, or
  "Failed to connect":** `scdaemon` (from a prior `gpg`) is holding the reader
  exclusively. `gpgconf --kill scdaemon`, then retry. The `disable-ccid` +
  `pcsc-shared` config above prevents the recurrence.
- **`ykman` does not see the device at all:** `ykman` derives the device purely
  from the **PC/SC reader name**, which must contain `Yubico YubiKey`. The
  default cfb-Key build names the reader `cfb-Key Security Key`, so `ykman` will
  not recognize it. Build the opt-in `VIDPID=Yubikey5` flavor (reader name
  `Yubico YubiKey CFBK OTP+FIDO+CCID`) to use `ykman` (see [build.md](build.md)).
- **Everything hangs after heavy USB debugging:** the `pcscd` + `scdaemon` +
  kernel USB stack can wedge in a way that surviving `pcscd`/`scdaemon`
  restarts or a re-plug do **not** clear. A **full host reboot** does. This is
  a host-stack quirk, not a firmware issue.
- **Verify the reader:** `pcsc_scan` (or `opensc-tool -l`) should list
  `cfb-Key Security Key` on the default build (or `Yubico YubiKey CFBK
  OTP+FIDO+CCID` on the opt-in `VIDPID=Yubikey5` build). On that opt-in build,
  `ykman info` should report `5.8.0` with all six applications enabled.
