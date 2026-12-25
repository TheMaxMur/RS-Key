# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors
{ pkgs }:
pkgs.picotool.overrideAttrs (old: {
  patches = (old.patches or [ ]) ++ [ ./picotool-ecdsa.patch ];
  postPatch = (old.postPatch or "") + ''
    cp ${./picotool-signature-tests.c} cfbk-signature-tests.c
    cat >> CMakeLists.txt <<'EOF'
    add_executable(cfbk-signature-tests cfbk-signature-tests.c)
    target_link_libraries(cfbk-signature-tests PRIVATE bintool)
    EOF
  '';
  postBuild = (old.postBuild or "") + ''
    ./cfbk-signature-tests
  '';
})
