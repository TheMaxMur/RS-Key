# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

{ pkgs }:
let
  # The clients have to agree on the libfido2 API and the draft algorithm IDs.
  libfido2 = pkgs.libfido2.overrideAttrs {
    version = "pr1004";
    src = pkgs.fetchFromGitHub {
      owner = "Yubico";
      repo = "libfido2";
      rev = "02324b5bffb976ad0ef7c1850abd44e93380602b";
      hash = "sha256-E3D5MobyBLjLL7iQGX+BG4xNx1WTYTTwvCYh6x5cgYQ=";
    };
    # This branch already enables POSIX.1-2024.
    postPatch = "";
  };
  openssh =
    (pkgs.openssh.override {
      inherit libfido2;
      withFIDO = true;
    }).overrideAttrs
      (old: {
        pname = "openssh-test-wip15";
        version = "10.6p2";
        src = pkgs.fetchFromGitHub {
          owner = "djmdjm";
          repo = "openssh-portable-wip";
          rev = "86470c5028db0af55ef1955ed323047ed29225cd";
          hash = "sha256-Gd6X1lFBHweUBwp0okD/FelrPIY4ozWbqw4fF7wVf+A=";
        };
        nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.autoreconfHook ];
      });
in
{
  inherit libfido2 openssh;
}
