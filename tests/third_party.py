#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""Run the vendored upstream suites against cfb-Key, with every divergence named.

`third_party/` holds three ecosystems' own conformance suites — pico-fido's,
pico-openpgp/Gnuk's and Yubico's (ykman's `tests/device`). They are somebody
else's tests under somebody else's license, so the run is steered from outside
by a pytest plugin and everything cfb-Key deliberately does not do for them is
listed in [`DIVERGENCES`] with its reason.

No assertion in those directories is ever edited — a disagreement about
behaviour belongs in that list, where it stays visible. A defect in the suite's
own harness is the other case: a test that raises in its own Python before a
byte reaches the device measures nothing at all, and listing it only records
that it is broken. Those are repaired in place, marked at the edit and in
`third_party/README.md`.

A listed test is `xfail(strict=True)`, not a skip. If it starts passing, the run
*fails* and says which entry to delete — because an allow-list that silently
absorbs a fixed divergence is how it rots, and this repo has already been bitten
by one that did (`tests/interop`).

    python tests/third_party.py fido            # the pico-fido suite
    python tests/third_party.py openpgp         # the OpenPGP card suite
    python tests/third_party.py ykman           # ykman's device tests
    python tests/third_party.py python-fido2    # Yubico's FIDO device tests
    python tests/third_party.py all -- -x       # everything; extra pytest args

The suites want a device that answers like a flashed no-touch build. Against
`tools/emu` that means `--usbip` on a Linux host (they use python-fido2's and
pyscard's own transports, which want real USB), and `pcscd` carrying the
`ccid-cfb-key` reader list for the card half. The card suites also run over the
emulator's socket; ykman's runs only there, the emulator started `--yubico`.
"""
import atexit
import os
import shutil
import sys
import tempfile
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import emu  # noqa: E402  (needs the path above)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Each suite, and whether the emulator's socket shim can stand in for its
# transport. `openpgp` reaches the card through pyscard alone, so the card socket
# is enough — no PC/SC, no USB, no root, which is what lets it run anywhere.
# `fido` is driven by python-fido2's own HID transport, which wants a real device:
# that one needs `--usbip`.
SUITES = {
    "fido": ("third_party/pico-fido-tests/pico-fido", False),
    "openpgp": ("third_party/openpgp-card-tests", True),
    # Yubico's own: ykman's `tests/device`, CCID half, against the Yubico identity. The
    # root is `tests/` because its conftest declares `--device`; nothing else there runs.
    "ykman": ("third_party/ykman-tests/tests", True),
    "python-fido2": ("third_party/python-fido2-tests/tests/device", False),
}

# What cfb-Key deliberately does not do the way these suites expect. The key is a
# substring of the pytest node id (`$` anchors its end); the value is why, in
# one line, aimed at whoever finds the entry in three years.
#
# Only *deliberate* divergences belong here. A test failing because cfb-Key is
# wrong is a bug, and putting it here hides it.
DIVERGENCES: dict[str, dict[str, str]] = {
    "python-fido2": {},
    "fido": {
        # An empty `saltEnc` is a parameter that is present and the wrong length,
        # not a missing one: §12.5 says to answer CTAP1_ERR_INVALID_LENGTH unless
        # the length is 32 or 64, and reserves CTAP2_ERR_MISSING_PARAMETER for the
        # key not being there at all. The suite sends `b""` and wants the latter.
        "test_035_hmac_secret.py::test_make_credential_hmac_secret_mc_empty_salt": "an empty saltEnc is present-but-wrong-length: §12.5 gives INVALID_LENGTH",
        # Both walk credentialManagement and interleave an unrelated command in
        # the middle, then expect the walk to continue. It no longer does, and
        # that is the reference behaviour: measured on a YubiKey 5.7.4, its
        # enumerate walk dies on an unrelated command, on a credentialManagement
        # subcommand that is not one of the two *Next* walkers, on a largeBlobs
        # command, and on a 35-second gap. cfb-Key matches all four.
        "test_multiple_enumeration[12345678-_test_enumeration_interleaved]": "an interleaved command retires the enumerate walk, as it does on a YubiKey 5.7.4",
        "test_multiple_enumeration_with_deletions[12345678-_test_enumeration_interleaved]": "an interleaved command retires the enumerate walk, as it does on a YubiKey 5.7.4",
        # Not a behaviour difference — the stream is there and matches the
        # reference. It is the no-touch build the suites require: on it this
        # precanned makeCredential answers in 6 ms, well inside `KEEPALIVE_MS`, so
        # there is no window to stream one in. The same emulator under `--touch`
        # streams UPNEEDED every ~100 ms; a YubiKey 5.7.4 answers this exact
        # request UPNEEDED at ~64 ms then KEEPALIVE_CANCEL at the test's 0.5 s
        # deadline (both measured). The stream itself is asserted by `tools/emu`'s
        # `hid_tests::a_cancel_reaches_a_job_waiting_for_a_touch`, in the gate.
        #
        # That 6 ms is the emulator's; nobody has timed it on a board. If a board's
        # keygen-and-flash outlasts `KEEPALIVE_MS` this XPASSes there — then gate
        # the entry on the serial (emulator `\x52\x53\x4bEMU\0\1`, board `cfb-key-0001`)
        # rather than dropping it.
        "test_055_hid.py::TestHID::test_keep_alive": "the no-touch build answers in 6 ms, inside KEEPALIVE_MS — no window to stream one (emulator; a slower board may XPASS)",
        # CTAP 2.1 §6.1.2: `up` is implicitly true for makeCredential and an
        # explicit `up: true` is accepted — only `up: false` is INVALID_OPTION.
        # The FIDO conformance tool checks both (MakeCredential Req-6, P-3/F-1)
        # and cfb-Key passes it; the suite asserts the opposite for `up: true`.
        "test_000_getinfo.py::test_Check_up_option": "CTAP 2.1 accepts an explicit up:true; only up:false is INVALID_OPTION",
        # CTAP 2.1 zero-length-pinUvAuthParam probe: PIN_INVALID when a PIN is set,
        # PIN_NOT_SET when it is not. The suite wants PIN_AUTH_INVALID — again the
        # 2.0 answer. Both halves are pinned by `conformance::pin`.
        "test_010_pin.py::test_zero_length_pin_auth": "the CTAP 2.1 probe answers PIN_INVALID, not PIN_AUTH_INVALID",
        # cfb-Key advertises `makeCredUvNotRqd`, under which CTAP 2.1 §6.1.2 lets a
        # NON-discoverable credential be made on presence alone. The suite asserts
        # PUAT_REQUIRED unconditionally, without reading the option.
        "test_010_pin.py::test_get_no_pin_auth": "makeCredUvNotRqd: a non-discoverable credential needs no token",
        "test_010_pin.py::test_make_credential_no_pin": "makeCredUvNotRqd: a non-discoverable credential needs no token",
        # Absent and empty algorithm lists use the same selection path. A
        # YubiKey 5.8.0 answers UNSUPPORTED_ALGORITHM for both (2026-09-30),
        # which `makecredential_tests` pins through the dispatcher.
        "test_020_register.py::test_missing_pubKeyCredParams$": "an absent pubKeyCredParams answers UNSUPPORTED_ALGORITHM, as on a YubiKey 5.8.0",
        # The test calls `device.reboot()` when it sees PIN_AUTH_BLOCKED and then
        # asserts PIN_AUTH_BLOCKED again — a ladder that only holds while that
        # reboot does nothing. Given a real power cycle (which the runner supplies,
        # see `_install_reboot`), the consecutive-mismatch counter clears at
        # attempt 4 exactly as §6.5.5.7 requires, and the next answer is
        # PIN_INVALID.
        "test_010_pin.py::test_lockout": "asserts a lockout its own reboot() is supposed to clear",
        # The request's keyAgreement is an all-zero point, which is not on P-256.
        # Refusing it (INVALID_PARAMETER) before deriving anything is the
        # invalid-curve defence; reaching the saltAuth check first would mean doing
        # ECDH with an attacker-chosen off-curve point.
        "test_035_hmac_secret.py::test_bad_auth": "the off-curve keyAgreement is refused before the salt MAC is looked at",
        # Both reach `SET CODE` with a 13-byte secret, so its `73` value is 14
        # bytes where a YubiKey 5.7.4 takes 15..=65 — that is where they fail now
        # (E59). Behind it, and the reason they were listed: after the card reset
        # the test performs, no applet is selected, so a bare LIST is 6D00, as on a
        # YubiKey 5.8.0, rather than 6982. Dropping the selection on a power transition
        # is deliberate — it is what makes a second local process re-authenticate
        # (ApduHandler::reset_card).
        "test_070_oath.py::test_auth": "a 13-byte access code; a card reset deselects the applet, so LIST without SELECT is 6D00; and it expects a re-SELECT to re-lock, where a YubiKey 5.8.0 keeps the VALIDATE",
        "test_070_oath.py::test_noauth": "a 13-byte access code; and a card reset deselects the applet, so LIST without SELECT is 6D00",
        # These send CALCULATE with a bare `74` tag — no length byte, no value —
        # which is not a TLV. With the encoded empty challenge `74 00` that ykman
        # actually sends, cfb-Key computes the same truncation these expect. It no
        # longer sends the same *bytes*: their literals (`45 d9 0f 25` for the IMF
        # case) are the raw 31-bit truncation, and a YubiKey 5.7.4 reduces it to
        # the credential's six digits, which cfb-Key now does too (E65).
        "test_070_oath.py::test_bothoath": "the challenge TLV is sent truncated (`74` with no length)",
        "test_070_oath.py::test_imf_overwrite": "the challenge TLV is sent truncated (`74` with no length)",
        "test_070_oath.py::test_imf_more": "the challenge TLV is sent truncated (`74` with no length)",
        # These enroll 7-byte and 9-byte HMAC secrets (`foo bar`, `blahonga!`).
        # A YubiKey 5.7.4 answers `6A80` and stores nothing below a 16-byte KEY
        # TLV — measured across the whole boundary — and cfb-Key matches the card
        # rather than pico-fido here (E34). `test_bothoath` and
        # `test_imf_overwrite` above enroll short secrets too; they were already
        # listed for the challenge TLV and now fail one step earlier.
        "test_070_oath.py::test_rename_prefix_extension": "enrolls a 7-byte OATH secret; a YubiKey refuses a KEY TLV under 16 bytes",
        "test_070_oath.py::test_delete": "enrolls a 9-byte OATH secret; a YubiKey refuses a KEY TLV under 16 bytes",
        # The suite hardcodes its own device's limit (120) instead of reading
        # `maxRPIDsForSetMinPINLength`, which §6.11.4 tells platforms to read:
        # "Platform can track how many RP IDs it can set, by checking value of the
        # maxRPIDsForSetMinPINLength member". cfb-Key advertises 8, so 121 RP IDs
        # overrun MAX_RAW_SUBPARA before the count is reached and the answer is
        # REQUEST_TOO_LARGE. At *this* device's limit + 1 the answer is the
        # KEY_STORE_FULL the test wants — measured, not assumed.
        "test_037_minpinlength.py::test_setminpin_too_many_rpids": "the suite sends 121 RP IDs, ignoring the maxRPIDsForSetMinPINLength (8) §6.11.4 says to read",
        # CTAP 2.3.1 §12.9, verbatim: "authenticatorMakeCredential authenticator
        # extension output: None." The test asserts an authData extension output
        # the extension does not define. cfb-Key persists the flag and returns it
        # where §12.9 does define an output — getAssertion, and credMgmt 0x0C.
        "test_040_cred_mgmt.py::test_credential_management_reports_third_party_payment": "§12.9 defines NO makeCredential extension output for thirdPartyPayment",
        # The CTAPHID MSG channel exposes the cfb-Key vendor AID (`F0 00 00 00 01`),
        # not the Yubico Management one — device config over FIDO is CTAPHID `0x41`
        # here (docs/protocol.md §9), and ykman reaches management over CCID or its
        # own CTAPHID vendor commands, never an AID SELECT on MSG. The property the
        # test is named for holds: with the vendor applet selected a U2F VERSION is
        # 6D00, and after CTAPHID_INIT it is `U2F_V2 9000` again (`deselect_msg`).
        "test_055_hid.py::TestHID::test_msg_vendor_select_does_not_hijack_u2f_after_init": "the FIDO MSG channel carries the cfb-Key vendor AID, not the Management one",
    },
    # The first three entries are one question, and the spec answers it twice,
    # differently.
    #
    # §4.4.1: "Simple DOs (S) return only the value with GET DATA. Constructed DOs
    # (C, marked yellow) are returned INCLUDING THEIR TAG AND LENGTH."
    # §7.2.6, worked example: `00 CA 00 65 00` → `5B 0B … 5F2D 02 … 5F35 01 31`,
    # with no `65` wrapper at all.
    #
    # cfb-Key follows §4.4.1 and sends the wrapper (`7a 05 93 03 …`); the
    # Gnuk-derived suite follows the §7.2.6 example and expects the children alone.
    # GnuPG 2.4.8 reads our card completely — every field of `gpg --card-status`,
    # including everything inside DO 6E — so both framings are live in the wild and
    # the dominant client copes with either.
    #
    # Listed rather than "fixed" because moving to the other reading is a wire
    # change: a `bcdDevice` bump and every reader of these DOs (`tools/tui`'s
    # `ber_find`, `tools/cfbk`, the trusted display's OpenPGP screens) revisited.
    # That is the maintainer's call on an ambiguous spec, not a test's.
    "openpgp": {
        "::test_ds_counter": "§4.4.1 vs §7.2.6: we send DO 7A with its own tag; the example omits it",
        "::test_app_data": "§4.4.1 vs §7.2.6: we send DO 6E with its own tag; the example omits it",
        # This one asks a second question too: with the wrapper gone we would send
        # `5b 00 5f 2d 00 5f 35 00`, and the suite wants an unset cardholder DO to
        # be empty rather than to carry empty children. §4.4.1 allows a zero-length
        # Name; whether it must be absent is unstated.
        "::test_name_lang_sex": "§4.4.1 vs §7.2.6 wrapper, plus: unset cardholder children present vs absent",
        # The same wrapper question, reached through the new pcsc section: it reads
        # DO 6E and asserts the response *starts* with the child tag `4F`. It fails a
        # line earlier now, on 5F52: it pins pico-openpgp's historical bytes.
        "::test_openpgp_status_objects": "5F52 is a YubiKey 5.8.0's historical bytes, not the pico-openpgp ones pinned here; past it, §4.4.1 vs §7.2.6: DO 6E starts 6E, not 4F",
        # 5F52 carries a YubiKey 5.8.0's historical bytes. The suite accepts those only
        # from a card it knows is a YubiKey, and `is_yubikey` is never set.
        "test_000_initial_card.py::test_historical_bytes": "5F52 is a YubiKey 5.8.0's historical bytes, which the suite accepts only from a card it knows is a YubiKey",
        # Replacing or changing a password does not drop the security status the
        # OLD one earned. Gnuk clears it, so this suite verifies PW1 no. 82 early,
        # then resets PW1 through the admin, then expects the private DOs shut.
        # Measured on a YubiKey 5.7.4, each phase from its own power cycle:
        # VERIFY 82 -> GET 0103 9000 -> RESET RETRY COUNTER (admin, new PW1) ->
        # GET 0103 still 9000; the same across CHANGE REFERENCE DATA. The
        # reference keeps the latch, so cfb-Key does. The `_fail_` name describes
        # the state the suite believes it is in: no VERIFY appears in these cases.
        "::test_private_do_0101_write_fail_with_pw1_81": "a replaced PW1 does not drop the old PW1.82 latch; a YubiKey 5.7.4 keeps it too",
        "::test_private_do_0102_write_fail_with_pw1": "a replaced PW1 does not drop the old PW3 latch; a YubiKey 5.7.4 keeps it too",
        "::test_private_do_0103_read_fail_without_auth": "a replaced PW1 does not drop the old PW1.82 latch; a YubiKey 5.7.4 keeps it too",
        "::test_private_do_0103_read_fail_with_pw1_81": "a replaced PW1 does not drop the old PW1.82 latch; a YubiKey 5.7.4 keeps it too",
        "::test_private_do_0104_read_fail_without_auth": "a replaced PW1 does not drop the old PW3 latch; a YubiKey 5.7.4 keeps it too",
        "::test_private_do_0104_read_fail_with_pw1": "a replaced PW1 does not drop the old PW3 latch; a YubiKey 5.7.4 keeps it too",
        # C0 read alone is 6B00, as on a YubiKey 5.8.0, where the suite skips this.
        # Past that, the pattern pins byte 1 to one of Gnuk's four values and the
        # DO's shape to Gnuk's build; cfb-Key advertises a different set (no secure
        # messaging, a different maximum challenge, its own DO lengths), so the
        # string could not match either, and nothing about that is a defect.
        "test_000_initial_card.py::test_extended_capabilities": "C0 is 6B00 read alone, as on a YubiKey 5.8.0, where the suite skips this; past it the pattern pins Gnuk's own capability bits",
        # The three `_ok_with_pw3` cells are NOT listed: they pass, but not
        # because PW3 has any authority over `0101`/`0103` — it does not, on this
        # card or on a YubiKey 5.7.4 (VERIFY 83 alone answers 6982 to both, each
        # phase measured from its own power cycle). They pass because the PW1.82
        # the suite verified earlier is still standing, for the same reason the
        # `_fail_` cells above are listed. Do not re-add them: strict xfail would
        # turn a pass back into a failure, which is how they were found.
        # Both halves of this one are content errors, not length errors: an ECDSA
        # attribute whose OID is 16 zero bytes, and an RSA attribute truncated to
        # two. The spec's own gloss splits them — `6700 Wrong length (Lc and/or
        # Le)` is about the ISO length fields, `6A80 Incorrect parameters in the
        # command data field` is about the content. cfb-Key answers 6A80 to both;
        # the rejection the test is named for happens either way.
        "::test_openpgp_rejects_invalid_algorithm_attributes": "6A80 (bad data field) rather than 6700, whose gloss is 'Lc and/or Le'",
        # CHANGE REFERENCE DATA with P2 = 82, **on OpenPGP**. §7.2.3 defines exactly
        # two: "P2 81 (PW1) or 83 (PW3)", and an undefined P2 there is what
        # `6B00 Wrong parameters P1-P2` is for. Not a rule about the status word in
        # general: PIV's own CHANGE REFERENCE DATA answers 6A88 to an undefined P2,
        # because a YubiKey 5.7.4 does — measured, 3 runs. cfb-Key answers 6B00 for
        # OpenPGP's 82 and 84 alike.
        "::test_openpgp_reset_code_and_pw_status": "§7.2.3 defines P2 81/83 only, so 82 is 6B00 (wrong P1-P2), not 6A88",
        # A wrong password is 6982, a YubiKey 5.8.0's answer, where OpenPGP 3.4 §7.2.2
        # says 63Cx. The suite's verify_pw1/verify_pw3 fall back to the factory
        # password only on 63cx, so the first raises; the three after it sign on the
        # PW1 status it would have left behind, and meet 6982 there.
        "::test_openpgp_pin_put_data_and_change": "a wrong PW1 is 6982 as on a YubiKey 5.8.0; the suite's verify_pw1 falls back only on 63Cx (§7.2.2)",
        "::test_openpgp_imported_ec_crypto": "PSO:CDS 6982: no PW1 status, which test_openpgp_pin_put_data_and_change leaves before its wrong-password 6982 stops it",
        "::test_openpgp_imported_rsa_crypto": "PSO:CDS 6982: no PW1 status, which test_openpgp_pin_put_data_and_change leaves before its wrong-password 6982 stops it",
        "::test_openpgp_keygen_public_key_round_trip": "PSO:CDS 6982: no PW1 status, which test_openpgp_pin_put_data_and_change leaves before its wrong-password 6982 stops it",
        # Reported firmware version. cfb-Key reports `FW_VERSION` — a current YubiKey 5's
        # by default, `FW_VERSION=X.Y.Z` at build time — and the suite hardcodes its own
        # device's 5.7.0. One number, read through the Management DeviceInfo TLV and
        # through PIV GET VERSION.
        "::test_management_applet_config": "the suite hardcodes its own 5.7.0; cfb-Key reports FW_VERSION",
        "::test_piv_basic_version_serial_and_object_round_trip": "the suite hardcodes its own 5.7.0; cfb-Key reports FW_VERSION",
        # Replaying a single-auth challenge as a mutual-auth witness. cfb-Key
        # refuses it a step earlier than the suite expects — on the challenge
        # *kind* (`ChallengeKind::MutualWitness`, audit run-34), so it never
        # reaches the witness comparison that would answer 6984. 6A80 is the
        # bad-data-field code for a witness the card never issued.
        "::test_piv_management_auth_flow_binding": "the replayed witness is refused by challenge kind (6A80) before the comparison that answers 6984",
        # GET PUBLIC KEY on an empty slot: the suite wants 6581 only from a card it
        # knows is a YubiKey, and this harness never says so. cfb-Key answers 6581 as
        # a YubiKey 5.8.0 does — all three slots, RSA and P-256 attributes, two rounds.
        "test_000_initial_card.py::test_public_key_1": "6581 for an empty slot, as a YubiKey 5.8.0 answers; the suite wants 6A88 from a card it does not know is one",
        "test_000_initial_card.py::test_public_key_2": "6581 for an empty slot, as a YubiKey 5.8.0 answers; the suite wants 6A88 from a card it does not know is one",
        "test_000_initial_card.py::test_public_key_3": "6581 for an empty slot, as a YubiKey 5.8.0 answers; the suite wants 6A88 from a card it does not know is one",
        # A DO nested in 6E answers GET DATA 6B00 on its own, as on a YubiKey 5.8.0,
        # key or no key; the suite reads these one by one and skips each on a card
        # it knows is a YubiKey. Each reason also names what fails past the read.
        "test_000_initial_card.py::test_fingerprint_": "C5 and C7-C9 are 6B00 read alone, as on a YubiKey 5.8.0, where the suite skips this; past it `_all` wants Gnuk's three entries, C5 has four",
        "test_000_initial_card.py::test_ca_fingerprint_": "C6 and CA-CC are 6B00 read alone, as on a YubiKey 5.8.0, where the suite skips this; past it `_all` wants Gnuk's three entries, C6 has four",
        "test_000_initial_card.py::test_timestamp_": "CD and CE-D0 are 6B00 read alone, as on a YubiKey 5.8.0, where the suite skips this; past it `_all` wants Gnuk's three entries, CD has four",
        "test_000_initial_card.py::test_key_attributes_": "C1-C3 are 6B00 read alone, as on a YubiKey 5.8.0, where the suite skips this; past it RSA-2048 reads 01 0800 0011 00, the suite wants Gnuk's 0020",
        "test_091_reset_attr.py::Test_Reset_ATTRS::test_keyattr_reset_": "the PUT restores the attribute; C1-C3 read alone after it are 6B00, as on a YubiKey 5.8.0, where the suite skips the read; past it the card stores 0011 for the 0020 it was sent",
    },
    "ykman": {
        # A capacity cfb-Key keeps on purpose: more accounts than a YubiKey holds.
        "cli/test_oath.py::TestOATH::test_add_max_creds": "cfb-Key holds 255 OATH accounts; the suite wants a YubiKey 5.7's 64, the 65th refused",
        # brainpoolP512r1 (OID tail 01 01 0D): no no_std arithmetic for it yet.
        "\\x01\\x01\\r]": "brainpoolP512r1 is not offered: no no_std arithmetic for it (docs/guides/openpgp.md)",
    },
}

# Whole modules that exercise a *vendor extension* cfb-Key does not implement.
# Unlike a divergence these are removed at collection, because an xfail still runs
# the test: admin-less mode expects PW3 verification to fail, and on a card without
# it those are three wrong admin PINs — the counter blocks and every later module
# fails on a card the suite itself bricked. Deselecting the feature took the run
# from 192 failures to 13; the difference was all cascade.
#
# This is upstream's own `skip_gnuk_only_tests` fixture, reinstated from outside
# after upstream deleted it. Removing an entry is a claim that cfb-Key grew the
# feature, and the tests are here to check that claim.
INAPPLICABLE: dict[str, dict[str, str]] = {
    "python-fido2": {},
    "fido": {},
    "openpgp": {
        # Gnuk's admin-less mode: setting PW1 equal to PW3 makes PW1 authorize
        # admin operations, and PW3 then answers 6982 rather than counting down.
        # OpenPGP Card 3.4.1 does not mention it — the phrase appears nowhere in
        # the spec — and it is a security-relevant privilege change, so adopting it
        # is a maintainer's decision, not a test's.
        "010_kdfnone/test_040_adminless_kdfnone.py": "Gnuk admin-less mode: PW1 gains admin rights, absent from OpenPGP Card 3.4.1",
        "010_kdfnone/test_041_adminless_kdfnone.py": "runs inside the admin-less block above",
        "010_kdfnone/test_042_adminless_kdfnone.py": "runs inside the admin-less block above",
        "010_kdfnone/test_043_adminless_kdfnone.py": "runs inside the admin-less block above",
        "010_kdfnone/test_044_adminless_kdfnone.py": "runs inside the admin-less block above",
        "010_kdfnone/test_045_adminless_kdfnone.py": "runs inside the admin-less block above",
        "010_kdfnone/test_046_adminless_kdfnone.py": "runs inside the admin-less block above",
        "010_kdfnone/test_047_adminless_upgrade_kdfnone.py": "opts an admin-full card into admin-less mode explicitly",
        "030_kdfsingle/test_070_adminless_kdfsingle.py": "Gnuk admin-less mode, over a single-salt KDF",
        "030_kdfsingle/test_071_adminless_kdfsingle.py": "runs inside the admin-less block above",
        "030_kdfsingle/test_072_adminless_kdfsingle.py": "runs inside the admin-less block above",
        "030_kdfsingle/test_073_adminless_kdfsingle.py": "runs inside the admin-less block above",
        "030_kdfsingle/test_074_adminless_kdfsingle.py": "runs inside the admin-less block above",
        "030_kdfsingle/test_075_adminless_kdfsingle.py": "runs inside the admin-less block above",
        # Clearing PW3 to the empty string — the doorway into admin-less mode, and
        # upstream's own comment used to read "Gnuk specific feature of clear PW3"
        # before the guard was dropped. §4.3.1 puts PW3 at "8 characters/digits
        # minimum", so a zero-length new PW3 is 6985 here (the APDU is well
        # formed; it is the value inside it the card will not take).
        "010_kdfnone/test_019_adminfull_kdfnone.py": "clearing PW3 to empty: §4.3.1 sets an 8-character minimum",
        "020_kdffull/05_finalize/test_059_adminfull_kdffull.py": "clearing PW3 to empty: §4.3.1 sets an 8-character minimum",
        "030_kdfsingle/test_066_adminfull_kdfsingle.py": "clearing PW3 to empty: §4.3.1 sets an 8-character minimum",
        "030_kdfsingle/test_076_adminless_kdfsingle.py": "clearing PW3 to empty: §4.3.1 sets an 8-character minimum",
    },
    "ykman": {
        "test_hsmauth.py": "YubiHSM Auth: cfb-Key has no hsmauth application",
        "test_securitydomain.py": "the GlobalPlatform security domain: cfb-Key has no SCP03/SCP11",
        "test_scp.py": "SCP03/SCP11 secure channels: cfb-Key has none",
        # This runner's limit, not cfb-Key's: it serves CCID and hides HID, and on USB
        # ykman reaches OTP over the keyboard interface. They stay deselected here.
        "[OtpConnection": "OTP over the keyboard HID interface: the socket shim serves CCID only",
        "test_interfaces.py": "reopens every USB interface, HID ones included",
        "cli/test_otp.py::TestSlotCalculate": "`ykman otp calculate` on USB needs the OTP HID connection",
    },
}

# Sections moved to the end of the run. `040_pcsc_extra` switches applets (PIV,
# Management) and restores the OpenPGP selection on its last line — a line an
# xfailed test never reaches, which leaves the next section talking to the wrong
# applet (VERIFY answers 6A88, PUT DATA 6D00). Ordering it last costs nothing,
# because nothing comes after it, and keeps a listed divergence from failing seven
# tests in `090_finalize` that have nothing to do with it.
LAST: dict[str, tuple[str, ...]] = {
    "python-fido2": (),
    "fido": (),
    "openpgp": ("040_pcsc_extra/",),
    "ykman": (),
}


def _match(patterns, nodeid):
    """Longest substring pattern and reason; `$` anchors the end of the node id."""
    hits = [(pattern, reason) for pattern, reason in patterns.items()
            if (nodeid.endswith(pattern[:-1]) if pattern.endswith("$") else pattern in nodeid)]
    return max(hits, key=lambda hit: len(hit[0]), default=(None, None))


class Plugin:
    """Steers a vendored suite from outside: the power cycle it cannot ask for,
    the sections that must not poison the card, and the divergences it does not
    know about."""

    def __init__(self, suite):
        self.suite = suite
        self.marked = []
        self.dropped = {}

    def pytest_configure(self, config):
        _install_power_cycle()
        _install_reboot()
        config.addinivalue_line("markers", "cfbk_divergence: expected, and why")

    def pytest_fixture_setup(self, fixturedef, request):
        if self.suite == "python-fido2" and fixturedef.argname == "dev_manager":
            if not request.config.getoption("no_device"):
                _install_fido2(fixturedef.func.__globals__["DeviceManager"])

    def pytest_collection_modifyitems(self, config, items):
        import pytest

        keep, drop = [], []
        for item in items:
            pattern, reason = _match(INAPPLICABLE[self.suite], item.nodeid)
            if pattern:
                self.dropped.setdefault(pattern, [reason, 0])[1] += 1
                drop.append(item)
                continue
            _, reason = _match(DIVERGENCES[self.suite], item.nodeid)
            if reason:
                item.add_marker(
                    pytest.mark.xfail(reason=f"cfb-Key: {reason}", strict=True)
                )
                self.marked.append((item.nodeid, reason))
            keep.append(item)

        if drop:
            config.hook.pytest_deselected(items=drop)
        late = LAST[self.suite]
        items[:] = [i for i in keep if not any(p in i.nodeid for p in late)]
        items += [i for i in keep if any(p in i.nodeid for p in late)]

    def pytest_terminal_summary(self, terminalreporter):
        if self.dropped:
            terminalreporter.write_sep("=", "cfb-Key: not applicable (deselected)")
            for pattern, (reason, count) in self.dropped.items():
                terminalreporter.write_line(f"  {pattern} ({count})\n      {reason}")
        if not self.marked:
            return
        terminalreporter.write_sep("=", "cfb-Key divergences (expected, xfail)")
        for nodeid, reason in self.marked:
            terminalreporter.write_line(f"  {nodeid}\n      {reason}")


def _install_fido2(manager):
    """Supply the operator's selection and replug in the isolated USB/IP guest."""
    from dataclasses import replace
    from fido2.ctap2 import Ctap2
    from _device import find_fido2

    def select(self):
        device = find_fido2()
        if device is None:
            raise RuntimeError("python-fido2: no cfb-Key USB/IP device")
        Ctap2(device).reset()
        return device

    def reconnect(self):
        before = self.info
        emu.power_cycle()
        after = self.info
        assert replace(before, enc_identifier=None, enc_cred_store_state=None) == replace(
            after, enc_identifier=None, enc_cred_store_state=None)
        return self.device

    manager._select = select
    manager._reconnect_usb = reconnect


def _install_power_cycle():
    """Let `authenticatorReset` through.

    cfb-Key accepts a reset only inside the CTAP 2.1 §6.6 power-up window, which
    an operator reopens by unplugging; pico-fido has no such window, so its
    fixtures reset whenever they like and every one of them would fail. On a
    board that gap is a human with a USB port. Against the emulator it is one
    message on the card socket, so the suite gets what it would have got from a
    person — rather than an allow-list entry per fixture, which would mark 60
    tests as divergent when the divergence is a single rule.
    """
    try:
        from fido2.ctap2.base import Ctap2
    except ImportError:
        return  # the card suite has no CTAP2 in it

    original = Ctap2.reset

    def reset(self, *args, **kwargs):
        emu.power_cycle()
        return original(self, *args, **kwargs)

    Ctap2.reset = reset


def _install_reboot():
    """Answer the suite's "Please reboot authenticator and hit enter".

    pico-fido's `Device.reboot()` prompts an operator and waits five seconds; the
    tests that call it are checking state a power cycle clears — cfb-Key's
    three-wrong-PINs-per-boot soft lock, which is exactly what the prompt is for.
    Left unanswered it times out and the device never actually rebooted, so those
    tests measure a lockout that was never lifted.

    The same operator stand-in the reset gets, for the same reason: a power cycle
    is one message on the card socket here.
    """
    conftest = sys.modules.get("conftest")
    device = getattr(conftest, "Device", None)
    if device is None or not hasattr(device, "reboot"):
        return

    original = device.reboot

    def reboot(self, *args, **kwargs):
        emu.power_cycle()
        return original(self, *args, **kwargs)

    device.reboot = reboot


# What ykman's PC/SC half takes for a USB YubiKey: it reads the kind off the reader name.
YKMAN_READER = "Yubico YubiKey OTP+FIDO+CCID 00 00"


def _install_ykman():
    """Point ykman at the emulator alone, and return the `--device` its fixtures want:
    a reader named like a YubiKey's, and HID backends that list nothing, since they
    would reach every real key on this host."""
    emu.EmuReader.name = YKMAN_READER
    # ykman's CLI records every serial it meets; the emulator's is none of the user's.
    os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(prefix="cfbk-ykman-")
    atexit.register(shutil.rmtree, os.environ["XDG_DATA_HOME"], True)
    if sys.platform == "darwin":
        _stub_macos_hid()
    import ykman.device
    from yubikit.core.fido import FidoConnection
    from yubikit.core.otp import OtpConnection

    for kind in (OtpConnection, FidoConnection):
        ykman.device._CONNECTION_LIST_MAPPING[kind] = lambda: []
    devices = ykman.device.list_all_devices()
    if len(devices) != 1:
        print(f"ykman sees {len(devices)} devices over the emulator socket: is tools/emu up?")
        return None
    return ["--device", str(devices[0][1].serial)]


def _stub_macos_hid():
    """nix Python's libffi aborts on macOS (`closures.c:258`) at the ctypes callbacks
    fido2's and ykman's macOS HID backends build on import; neither is used here."""

    def refuse(*_):
        raise OSError("HID is not served over the emulator socket")

    fido = types.ModuleType("fido2.hid.macos")
    fido.list_descriptors = lambda: []
    fido.get_descriptor = refuse
    fido.open_connection = refuse
    ykman_hid = types.ModuleType("ykman.hid.macos")
    ykman_hid.list_devices = lambda: []
    sys.modules.update({"fido2.hid.macos": fido, "ykman.hid.macos": ykman_hid})


def run(suite, extra):
    import pytest

    rel, shim = SUITES[suite]
    if shim:
        emu.install()
    if suite == "ykman":
        device = _install_ykman()
        if device is None:
            return 1
        extra = [*device, *extra]
    print(f"== {suite}: {rel}{' (over the emulator socket)' if shim else ''}")
    return pytest.main([os.path.join(ROOT, rel), *extra], plugins=[Plugin(suite)])


def main():
    args = sys.argv[1:]
    which = args[0] if args and not args[0].startswith("-") else "all"
    extra = [a for a in args[1:] if a != "--"]
    if which not in (*SUITES, "all"):
        sys.exit(f"usage: {sys.argv[0]} [{'|'.join(SUITES)}|all] [pytest args…]")

    codes = {s: run(s, extra) for s in (SUITES if which == "all" else [which])}
    for suite, code in codes.items():
        print(f"{suite}: pytest exit {code}")
    sys.exit(max(int(c) for c in codes.values()))


if __name__ == "__main__":
    main()
