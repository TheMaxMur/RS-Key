# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""cfbk status — a one-shot device overview (FIDO getInfo + secure-boot + backup).

`gather()` returns a plain dict so the same data can drive `--json` and the TUI.
Every channel is probed softly: an absent or erroring channel is reported, not
fatal.
"""
import json

from . import ccid, ctaphid
from .backup import CTAP_VENDOR, STATE as VENDOR_STATE
from .common import sanitize, sanitize_join
from .secureboot import copy_status, page_lock_text

RESCUE_AID = [0xA0, 0x58, 0x3F, 0xC1, 0x9B, 0x7E, 0x4F, 0x21]
INS_RESCUE_READ = 0x1E


def rescue_read(conn, p1, p2=0):
    return ccid.transmit(conn, [0x80, INS_RESCUE_READ, p1, p2, 0x00])


def read_secure_boot(conn):
    """P2=1 requests the policy checks. Older firmware ignores P2."""
    data, hi, lo = rescue_read(conn, 0x03, 1)
    if (hi, lo) != ccid.SW_OK or len(data) not in (3, 6):
        return None
    enabled, locked, slot = data[:3]
    if enabled not in (0, 1) or locked not in (0, 1) or locked > enabled:
        return None
    policy = None
    if len(data) == 6:
        page1, page2, hardened = data[3:]
        states = {0: False, 1: True, 0xFF: None}
        if page1 not in states or page2 not in states or hardened not in (0, 1):
            return None
        if locked and (page1, page2, hardened) != (1, 1, 1):
            return None
        policy = {"page1_lock_complete": states[page1], "page2_lock_complete": states[page2],
                  "hardening_complete": bool(hardened)}
    return {"enabled": bool(enabled), "locked": bool(locked), "bootkey": slot, "policy": policy}


def print_secure_boot(sb, indent=""):
    state = "LOCKED" if sb["locked"] else "ENABLED (policy unconfirmed)" if sb["enabled"] else "not enabled"
    print(f"{indent}secure boot: {state}  (bootkey {sb['bootkey']:#x})")
    policy = sb.get("policy")
    if policy is None:
        print(f"{indent}  policy   : details unavailable on this firmware")
        return
    print(indent + "  " + page_lock_text(policy["page1_lock_complete"], policy["page2_lock_complete"]))
    print(f"{indent}  hardening: {copy_status(policy['hardening_complete'])}")


def rescue_serial(d, s1, s2):
    """8-byte chip serial (hex) from a rescue SELECT response, or None (protocol.md §7)."""
    if (s1, s2) != ccid.SW_OK or len(d) < 12:
        return None
    return d[4:12].hex()


def _fw(v):
    return f"{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}.{v & 0xFF}" if isinstance(v, int) else None


def backup_fields(m):
    """The `status` fields carried by a decoded BACKUP_STATE map (protocol.md §9).

    Split from `_fido` so the KEY NUMBERS are assertable: that function opens a HID
    device, so no host test can reach this decode, and a wrong key here is silent —
    every field is optional and a miss just drops it.
    """
    out = {"backup": {"sealed": bool(m.get(1)), "has_seed": bool(m.get(2))}}
    if 3 in m:  # soft-lock state (bcdDevice >= 0x0742)
        out["lock"] = {"locked": bool(m.get(3)), "unlocked": bool(m.get(4))}
    if 5 in m:  # at-rest scrub re-arm health (bcdDevice >= 0x09C5)
        out["rescrub_refused"] = bool(m.get(5))
    return out


def _fido():
    """getInfo + backup state over one HID session; {} if no FIDO device."""
    info = ctaphid.find()
    if not info:
        return {"present": False}
    out = {"present": True}
    dev = ctaphid.hid.device()
    dev.open_path(info["path"])
    try:
        cid = ctaphid.ctaphid_init(dev)
        r = ctaphid.send_cbor(dev, cid, bytes([ctaphid.CTAP_GET_INFO]))
        if r[0] == 0:
            gi = ctaphid.decode(r[1:])
            out["versions"] = gi.get(1)
            out["aaguid"] = gi.get(3).hex() if gi.get(3) else None
            out["fw"] = _fw(gi.get(14))
            opts = gi.get(4) or {}
            out["clientPin"] = bool(opts.get("clientPin"))
            out["options"] = sorted(k for k, v in opts.items() if v)
        rb = ctaphid.send_cbor(dev, cid, bytes([CTAP_VENDOR]) + ctaphid.enc({1: VENDOR_STATE}))
        if rb[0] == 0:
            out.update(backup_fields(ctaphid.decode(rb[1:])))
    except Exception as e:
        out["error"] = str(e)
    finally:
        dev.close()
    return out


def _secure_boot():
    """rescue READ P1=0x03 (+0x06 anti-rollback) over CCID; None if unavailable."""
    try:
        conn = ccid.connect()
    except (SystemExit, Exception):
        return None
    try:
        sel, s1, s2 = ccid.select(conn, RESCUE_AID)
        if (s1, s2) != ccid.SW_OK:
            return {"available": False}
        serial = rescue_serial(sel, s1, s2)
        boot = read_secure_boot(conn)
        if boot is None:
            return {"available": False}
        out = {"available": True, **boot, "serial": serial}
        d, s1, s2 = rescue_read(conn, 0x06)
        if (s1, s2) == ccid.SW_OK and len(d) >= 3:  # bcdDevice >= 0x074A
            out["rollback"] = {"required": bool(d[0]), "version": d[1], "capacity": d[2]}
        return out
    except Exception as e:
        return {"available": False, "error": str(e)}


def gather():
    sb = _secure_boot()
    return {"fido": _fido(), "secure_boot": sb, "serial": (sb or {}).get("serial")}


def register(sub):
    p = sub.add_parser("status", help="device overview (FIDO + secure-boot + backup)")
    p.add_argument("--json", action="store_true", help="machine-readable (for the TUI)")
    p.set_defaults(func=run)


def run(args):
    s = gather()
    if args.json:
        print(json.dumps(s))
        return
    if s.get("serial"):
        print(f"serial     : {s['serial']}")
    f = s["fido"]
    if not f.get("present"):
        print("FIDO HID   : not found")
    else:
        print(f"FIDO HID   : present  fw {f.get('fw')}  aaguid {(f.get('aaguid') or '')[:16]}…")
        print(f"  versions : {sanitize_join(f.get('versions'))}")
        print(f"  clientPin: {f.get('clientPin')}")
        b = f.get("backup")
        if b:
            print(f"  backup   : sealed={b['sealed']}  has_seed={b['has_seed']}")
        lk = f.get("lock")
        if lk:
            state = "LOCKED" + (" (unlocked this session)" if lk["unlocked"] else " — FIDO ops disabled") if lk["locked"] else "off"
            print(f"  seed lock: {state}")
        # Only on trouble: it says the flash refused a re-arm of the at-rest scrub
        # this power cycle, which no other channel reports — a wipe answers success
        # over it by design. It does NOT mean the hardening marker is wrong.
        if f.get("rescrub_refused"):
            print("  at-rest  : a scrub re-arm was REFUSED this power cycle (flash fault)")
    sb = s["secure_boot"]
    if not sb or not sb.get("available"):
        print("secure boot: (CCID unavailable)")
    else:
        print_secure_boot(sb)
        rb = sb.get("rollback")
        if rb:
            state = "required" if rb["required"] else "not required (versionless images still boot)"
            print(f"  rollback : {state}  boot version {rb['version']}/{rb['capacity']}")
