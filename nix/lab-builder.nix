# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  pkgs,
  launcher,
  version,
  sourceRoot,
}:
let
  run = pkgs.writeShellScript "rs-key-lab-builder" ''
    set -eu
    export RSK_LAB_SOURCE=path:${sourceRoot}
    export RSK_LAB_BUILDER=1
    export PATH=${
      pkgs.lib.makeBinPath [
        pkgs.nix
        pkgs.coreutils
        pkgs.gitMinimal
      ]
    }
    export NIX_CONFIG="sandbox = false
    build-users-group =
    accept-flake-config = false"
    exec ${launcher}/bin/rs-key-lab "$@" build
  '';
in
pkgs.dockerTools.buildLayeredImage {
  name = "rs-key-lab-builder";
  tag = "local";
  contents = [
    pkgs.dockerTools.binSh
    pkgs.dockerTools.fakeNss
    pkgs.cacert
  ];
  includeNixDB = true;
  extraCommands = ''
    mkdir -p tmp root
    chmod 1777 tmp
  '';
  config = {
    Entrypoint = [ "${run}" ];
    Env = [
      "HOME=/root"
      "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt"
    ];
    Labels."org.opencontainers.image.version" = version;
  };
}
