# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{ pkgs, launcher }:
pkgs.dockerTools.buildLayeredImage {
  name = "rs-key-lab";
  tag = "local";
  contents = [
    launcher
    pkgs.dockerTools.binSh
  ];
  extraCommands = ''
    mkdir -p tmp
    chmod 1777 tmp
  '';
  config = {
    Entrypoint = [ "${launcher}/bin/rs-key-lab" ];
    User = "65532:65532";
    Env = [
      "HOME=/tmp"
      "TMPDIR=/tmp"
    ];
  };
}
