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
            clients = [
              rskPython
              config.boot.kernelPackages.usbip
              pkgs.libfido2
              pkgs.openssh
              pkgs.openssl
              pkgs.opensc
              pkgs.gnupg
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
            services.pcscd.enable = true;
            services.timesyncd.enable = false;
            environment.systemPackages = clients;
            systemd.services."serial-getty@${tty}".enable = false;
            systemd.services.rs-key-lab = {
              wantedBy = [ "multi-user.target" ];
              after = [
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
                export HOME=/root PYTHONDONTWRITEBYTECODE=1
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
