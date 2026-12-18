# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  pkgs,
  nixpkgs,
  rskPython,
  ccidOverlay,
}:
let
  inherit (pkgs.stdenv.hostPlatform) system isAarch64;
  tty = if isAarch64 then "ttyAMA0" else "ttyS0";
  guest =
    (nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        (nixpkgs + "/nixos/modules/profiles/minimal.nix")
        (nixpkgs + "/nixos/modules/profiles/qemu-guest.nix")
        (
          { config, pkgs, ... }:
          let
            preview = import ./lab-clients.nix { inherit pkgs; };
            rsk = pkgs.writeShellScriptBin "rsk" ''
              exec ${rskPython}/bin/python -m rsk "$@"
            '';
            libs = with pkgs; [
              openssl
              zlib
              libcbor
              udev
              preview.libfido2
            ];
            dev = map pkgs.lib.getDev libs;
            clients = [
              pkgs.firefox
              pkgs.gcc
              pkgs.gnumake
              pkgs.cmake
              pkgs.autoconf
              pkgs.automake
              pkgs.pkg-config
              pkgs.perl
              pkgs.gnused
              pkgs.diffutils
              pkgs.findutils
              pkgs.which
              pkgs.file
              pkgs.binutils
              rsk
              pkgs.openssl
              pkgs.gnupg
              pkgs.gnugrep
              pkgs.iproute2
              pkgs.gawk
              rskPython
              config.boot.kernelPackages.usbip
              pkgs.libfido2
              pkgs.openssh
              pkgs.opensc
              pkgs.yubikey-manager
              pkgs.pcsclite
              pkgs.coreutils
              pkgs.bashInteractive
            ];
          in
          {
            nixpkgs.overlays = [ ccidOverlay ];
            nix.enable = false;
            boot.loader.grub.enable = false;
            boot.kernelParams = [
              "console=${tty}"
              "quiet"
              "panic=1"
            ];
            boot.initrd.availableKernelModules = [
              "squashfs"
              "virtio_blk"
            ];
            boot.kernelModules = [
              "vhci-hcd"
              "9pnet_virtio"
              "9p"
            ];
            fileSystems = {
              "/" = {
                device = "tmpfs";
                fsType = "tmpfs";
              };
              "/nix/store" = {
                device = "/dev/vda";
                fsType = "squashfs";
                options = [ "ro" ];
                neededForBoot = true;
              };
            };

            # There is no default route. Only the USB/IP peer lives on this link.
            networking.useDHCP = false;
            networking.usePredictableInterfaceNames = false;
            networking.interfaces.eth0.ipv4.addresses = [
              {
                address = "10.0.2.15";
                prefixLength = 24;
              }
            ];
            users.groups.sshd = { };
            users.users.sshd = {
              isSystemUser = true;
              group = "sshd";
              home = "/var/empty";
            };
            users.users.lab = {
              isNormalUser = true;
              hashedPassword = "*";
            };
            environment.etc."lab/opensc-pkcs11.so".source = "${pkgs.opensc}/lib/opensc-pkcs11.so";
            environment.etc."lab/libpcsclite.so".source = "${
              pkgs.pcsclite.lib or pkgs.pcsclite
            }/lib/libpcsclite.so.1";
            services.pcscd.enable = true;
            services.timesyncd.enable = false;
            environment.systemPackages = clients;
            environment.etc."lab/preview/libfido2".source = preview.libfido2;
            environment.etc."lab/preview/openssh".source = preview.openssh;
            environment.etc."lab/python/rsk".source = ../tools/rsk;
            environment.etc."lab/versions.json".text = builtins.toJSON {
              stable = {
                libfido2 = pkgs.libfido2.version;
                openssh = pkgs.openssh.version;
              };
              preview = {
                libfido2 = preview.libfido2.src.rev;
                openssh = preview.openssh.src.rev;
              };
            };
            environment.variables.PYTHONPATH = "/etc/lab/python";
            systemd.services."serial-getty@${tty}".enable = false;
            systemd.services.rs-key-lab = {
              wantedBy = [ "multi-user.target" ];
              after = [
                "network-addresses-eth0.service"
                "network-online.target"
                "pcscd.service"
              ];
              wants = [ "network-online.target" ];
              path = clients ++ [ pkgs.util-linux ];
              serviceConfig = {
                Type = "oneshot";
                TimeoutStartSec = "infinity";
                StandardInput = "tty-force";
                StandardOutput = "tty";
                StandardError = "tty";
                TTYPath = "/dev/${tty}";
                ExecStopPost = "${pkgs.systemd}/bin/systemctl --no-block poweroff";
              };
              script = ''
                set -eu
                mkdir -p /lab /out
                mount -t 9p -o trans=virtio,version=9p2000.L,ro input /lab
                mount -t 9p -o trans=virtio,version=9p2000.L output /out
                export HOME=/root PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/etc/lab/python
                export PKG_CONFIG_PATH="${pkgs.lib.makeSearchPath "lib/pkgconfig" dev}:${pkgs.zlib.dev}/share/pkgconfig"
                export NIX_CFLAGS_COMPILE="${pkgs.lib.concatMapStringsSep " " (x: "-I${x}/include") dev}"
                export NIX_LDFLAGS="${pkgs.lib.concatMapStringsSep " " (x: "-L${pkgs.lib.getLib x}/lib") libs}"
                export CONFIG_SHELL=${pkgs.bash}/bin/bash
                exec ${rskPython}/bin/python -u /lab/guest.py
              '';
            };
            system.stateVersion = "25.05";
          }
        )
      ];
    }).config.system.build.toplevel;
  # The guest boots from a self-contained, read-only store. No virtiofsd,
  # host mounts, host Nix daemon or user namespaces are required in Docker.
  store = pkgs.callPackage (nixpkgs + "/nixos/lib/make-squashfs.nix") {
    storeContents = [ guest ];
    comp = "zstd -Xcompression-level 3";
    fileName = "rs-key-lab";
  };
in
pkgs.runCommand "rs-key-lab-guest"
  {
    # Kernel parameters reference the guest store inside the filesystem image.
    __structuredAttrs = true;
    unsafeDiscardReferences.out = true;
  }
  ''
    mkdir -p "$out"
    cp -L ${guest}/{kernel,initrd} "$out"
    cp ${store} "$out/store.img"
    echo "$(cat ${guest}/kernel-params) init=${guest}/init" >"$out/params"
  ''
