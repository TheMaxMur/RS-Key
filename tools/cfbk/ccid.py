# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""PC/SC (CCID) transport helpers shared by the cfbk subcommands."""
import sys

try:
    from smartcard.System import readers
except ImportError:
    readers = None

VENDOR_AID = [0xF0, 0x00, 0x00, 0x00, 0x01]

# ISO 7816-4 status words, as the (sw1, sw2) tuple transmit() returns.
SW_OK = (0x90, 0x00)
SW_COND_NOT_SATISFIED = (0x69, 0x85)
# A write the configuration lock refuses without its code (a YubiKey's answer too).
SW_COMMAND_NOT_ALLOWED = (0x69, 0x86)


def _require():
    if readers is None:
        sys.exit("missing dependency: pyscard (run `cfbk` from `nix develop`)")


# Linux pcscd uses the driver's friendly name, not the USB product string.
# Its appended USB serial (firmware/src/main.rs) identifies the interop build
# even when the driver's name drops the product's cfb-Key/CFBK marker.
CFBK_READER_TOKENS = ("cfb-Key", "CFBK", "(cfb-key-0001)")


def _is_cfbk(name):
    return any(tok in name for tok in CFBK_READER_TOKENS)


def find_reader(substr=None, exclusive=False):
    _require()
    rs = readers()
    if not rs:
        sys.exit("no PC/SC readers — is the device flashed and the CCID driver bound?")
    if substr is not None:
        return next((r for r in rs if substr in str(r)), rs[0])
    # No rs[0] fallback: a destructive command (e.g. `cfbk openpgp reset`) must never
    # land on someone else's card just because the cfb-Key's CCID interface is
    # unplugged, disabled, or rebranded via `cfbk hw --product` (audit run-30).
    hits = [r for r in rs if _is_cfbk(str(r))]
    if not hits:
        sys.exit(
            "no cfb-Key PC/SC reader found — check the device is plugged in, CCID is "
            f"enabled, and the reader name still matches. Readers seen: {[str(r) for r in rs]}"
        )
    # …and no first-match guess either, for the irreversible commands: the name is a
    # substring test over a host-settable USB string, so a second key left in app
    # mode — or a planted gadget — silently wins the race (audit run-32). Mirrors
    # common.connect_fido(exclusive=True).
    if exclusive and len(hits) > 1:
        sys.exit(
            "more than one cfb-Key CCID reader attached; unplug the others so an "
            f"irreversible command cannot land on the wrong one: {[str(r) for r in hits]}"
        )
    return hits[0]


def connect(substr=None, exclusive=False):
    conn = find_reader(substr, exclusive).createConnection()
    conn.connect()
    return conn


def transmit(conn, data):
    d, sw1, sw2 = conn.transmit(list(data))
    return bytes(d), sw1, sw2


def select(conn, aid):
    return transmit(conn, [0x00, 0xA4, 0x04, 0x00, len(aid)] + list(aid) + [0x00])


def reboot(conn=None, bootsel=True):
    """SELECT the vendor AID then the reboot command (P1=1 BOOTSEL, P1=0 app).

    Reboot-to-BOOTSEL now requires an on-device confirmation (the firmware gates
    it against a hostile host); a plain app restart (P1=0) stays ungated. Returns
    the (sw1, sw2) status word, or None when the device dropped off the bus before
    replying (the reboot is already under way). On a confirmed reboot the device
    resets after flushing SW_OK; on a decline it returns 6985 and stays put."""
    if conn is None:
        conn = connect()
    select(conn, VENDOR_AID)
    try:
        _, s1, s2 = transmit(conn, [0x00, 0x1F, 0x01 if bootsel else 0x00, 0x00, 0x00])
        return (s1, s2)
    except Exception:
        return None
