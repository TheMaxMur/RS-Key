# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

{
  pkgs,
  rskPython,
  smoke ? false,
}:
let
  inherit (pkgs) lib;
  preview = import ./compat-clients.nix { inherit pkgs; };
  libs = with pkgs; [
    openssl
    zlib
    libcbor
    udev
    preview.libfido2
  ];
  dev = map lib.getDev libs;
  versions = pkgs.writeText "versions.json" (
    builtins.toJSON {
      stable = {
        libfido2 = pkgs.libfido2.version;
        openssh = pkgs.openssh.version;
      };
      preview = {
        libfido2 = preview.libfido2.src.rev;
        openssh = preview.openssh.src.rev;
      };
      firefox = pkgs.firefox.version;
      opensc = pkgs.opensc.version;
      gnupg = pkgs.gnupg.version;
    }
  );
  rfc = pkgs.fetchurl {
    url = "https://www.rfc-editor.org/rfc/rfc10073.txt";
    hash = "sha256-88Gh4kme7GDFSmM0KBszQTByFMQZOCMKZdu3Edr7Q8A=";
  };
  fonts = pkgs.makeFontsConf { fontDirectories = [ pkgs.dejavu_fonts ]; };
  fixtures = pkgs.runCommand "rs-key-fixtures" { } ''
    mkdir -p "$out"/{tests,etc/rs-key-tests}
    cp ${../tests/_device.py} "$out/tests/_device.py"
    cp ${../tests/71_oath.py} "$out/tests/71_oath.py"
    cp ${../tests/72_yubico_otp.py} "$out/tests/72_yubico_otp.py"
    ${pkgs.python3}/bin/python ${../tests/compat/fixtures/rfc10073.py} ${rfc} > "$out/tests/rfc10073.json"
    ln -s ${versions} "$out/etc/rs-key-tests/versions.json"
  '';
  files = pkgs.runCommand "rs-key-clients" { } ''
    mkdir -p "$out"/{etc/rs-key-tests/preview,bin}
    ln -s ${preview.libfido2} "$out/etc/rs-key-tests/preview/libfido2"
    ln -s ${preview.openssh} "$out/etc/rs-key-tests/preview/openssh"
    ln -s ${pkgs.opensc}/lib/opensc-pkcs11.so "$out/etc/rs-key-tests/opensc-pkcs11.so"
    ln -s ${lib.getLib pkgs.pcsclite}/lib/libpcsclite.so.1 "$out/etc/rs-key-tests/libpcsclite.so"
    ln -s ${pkgs.bash}/bin/bash "$out/bin/sh"
    echo '127.0.0.1 localhost' > "$out/etc/hosts"
    echo 'root:x:0:0:root:/root:/bin/sh
    sshd:x:74:74:sshd:/var/empty:/bin/sh
    lab:x:1000:1000:lab:/tmp:/bin/sh' > "$out/etc/passwd"
    echo 'root:x:0:
    sshd:x:74:
    lab:x:1000:' > "$out/etc/group"
    echo 'lab:*:19000:0:99999:7:::' > "$out/etc/shadow"
  '';
  clients = pkgs.buildEnv {
    name = "rs-key-test-tools";
    paths = with pkgs; [
      bash
      coreutils
      gnused
      gnugrep
      gawk
      findutils
      file
      which
      diffutils
      perl
      gcc
      gnumake
      cmake
      autoconf
      automake
      pkg-config
      binutils
      firefox
      openssl
      gnupg
      libfido2
      openssh
      opensc
      pcsclite
      rskPython
    ];
    pathsToLink = [ "/bin" ];
  };
  suite = lib.fileset.toSource {
    root = ../tests/compat;
    fileset = lib.fileset.unions [
      ../tests/compat/reports.py
      ../tests/compat/scenarios
      ../tests/compat/suite.py
    ];
  };
  image = pkgs.dockerTools.buildLayeredImage {
    name = "rs-key-tests";
    tag = "local";
    contents = [
      fixtures
    ]
    ++ lib.optionals (!smoke) [
      clients
      files
    ];
    extraCommands = ''
      mkdir -p root tmp var/empty var/tmp run/sshd opt/rs-key-tests
      chmod 1777 tmp var/tmp
      chmod 0700 root
    '';
    config = {
      Entrypoint = [
        "${rskPython}/bin/python"
        "-B"
        "${suite}/suite.py"
      ];
      Cmd = [ (if smoke then "fido2" else "all") ];
      Env = [
        "HOME=/root"
        "PATH=/bin"
        "PYTHONDONTWRITEBYTECODE=1"
      ]
      ++ lib.optionals (!smoke) [
        "FONTCONFIG_FILE=${fonts}"
        "PKG_CONFIG_PATH=${lib.makeSearchPath "lib/pkgconfig" dev}:${pkgs.zlib.dev}/share/pkgconfig"
        "NIX_CFLAGS_COMPILE=${lib.concatMapStringsSep " " (x: "-I${x}/include") dev}"
        "NIX_LDFLAGS=${lib.concatMapStringsSep " " (x: "-L${lib.getLib x}/lib") libs}"
        "CONFIG_SHELL=${pkgs.bash}/bin/bash"
      ];
    };
  };
in
pkgs.runCommand "rs-key-tests.tar" { nativeBuildInputs = [ pkgs.skopeo ]; } ''
  skopeo --tmpdir "$TMPDIR" --insecure-policy copy docker-archive:${image} oci-archive:$out:tests
''
