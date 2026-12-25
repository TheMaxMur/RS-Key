# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""cfbk fido — ykman-free FIDO2 management over the HID interface (needs python-fido2).

set-pin:       set or change the FIDO2 clientPIN (no touch).
list-passkeys: list discoverable credentials via credentialManagement (needs PIN).
attestation:   org attestation key/chain, and who gets vendor-facilitated EA.
"""
import sys
from getpass import getpass

from .common import add_pin_arg, device_has_pin, die, die_ctap_pin_error, resolve_pin, sanitize

#: Largest attestation chain the device accepts — `cfbk_fido::cert::ATT_CHAIN_MAX`,
#: the tightest of three ceilings: the store's per-value cap, the pinUvAuth MAC
#: scratch (`MAX_RAW_SUBPARA - ATT_SUBPARA_OVERHEAD`), and what leaves room for the
#: worst-case makeCredential inside `maxMsgSize`. The MAC scratch binds today. Kept
#: here so `attestation import` refuses an over-long chain before it touches the
#: device; `test_att_chain_max_still_matches_the_firmware` re-derives it from the
#: Rust sources so this number cannot drift.
ATT_CHAIN_MAX = 2132

#: authenticatorConfig vendorPrototype id for the vendor-facilitated (type 1)
#: enterprise-attestation RP list — `cfbk_fido::consts::CONFIG_EA_RPIDS`.
CONFIG_EA_RPIDS = 0x0E6841934E719BE7
#: `cfbk_fido::consts::MAX_EA_RPIDS`. Checked here so an over-long list is named
#: as such instead of coming back as a bare CTAP2_ERR_KEY_STORE_FULL.
MAX_EA_RPIDS = 8

try:
    from fido2.ctap import CtapError
    from fido2.hid import CtapHidDevice
    from fido2.ctap2 import Ctap2
    from fido2.ctap2.pin import ClientPin
    from fido2.ctap2.credman import CredentialManagement as CM
    from fido2.ctap2.config import Config
except ImportError:
    CtapHidDevice = None


def register(sub):
    p = sub.add_parser("fido", help="FIDO2 management (set PIN, list passkeys, attestation)")
    g = p.add_subparsers(dest="cmd", required=True)
    sp = g.add_parser("set-pin", help="set or change the FIDO2 clientPIN")
    add_pin_arg(sp, help="current FIDO2 PIN, when changing (prompted if omitted)")
    sp.add_argument("--new-pin", help="new FIDO2 PIN (prompted, with confirmation, if omitted)")
    sp.set_defaults(func=set_pin)
    lp = g.add_parser("list-passkeys", help="list discoverable credentials")
    add_pin_arg(lp)
    lp.set_defaults(func=list_passkeys)
    pp = g.add_parser("pin-policy", help="show or strengthen the FIDO2 PIN policy")
    add_pin_arg(pp)
    pp.add_argument("--min-length", type=int, choices=range(4, 64), metavar="4-63")
    pp.add_argument("--rp-id", action="append", help="RP allowed to read the PIN policy (repeatable)")
    pp.add_argument("--force-change", action="store_true", help="require changing the current PIN")
    pp.add_argument("--complexity", action="store_true", help="reject trivial PINs until factory reset")
    pp.set_defaults(func=pin_policy)

    a = g.add_parser("attestation", help="org attestation key/chain (enterprise)")
    ga = a.add_subparsers(dest="acmd", required=True)
    from . import pq_attestation
    pq_attestation.register(ga)
    i = ga.add_parser("import", help="install the P-256 org key and certificate chain")
    i.add_argument("--key", required=True, help="P-256 private key (PEM)")
    i.add_argument("--chain", required=True, help="cert chain, leaf first (PEM or concatenated DER)")
    add_pin_arg(i)
    i.set_defaults(func=att_import)
    c = ga.add_parser("clear", help="remove only the P-256 org attestation")
    add_pin_arg(c)
    c.set_defaults(func=att_clear)
    ga.add_parser("status", help="show the P-256 org attestation status").set_defaults(
        func=att_status)
    r = ga.add_parser("set-rpids",
                      help="set the RPs that get vendor-facilitated (type 1) EA")
    r.add_argument("rp_id", nargs="*", help=f"relying-party ids (max {MAX_EA_RPIDS})")
    r.add_argument("--clear", action="store_true", help="remove every listed RP")
    add_pin_arg(r, help="FIDO2 PIN (authenticatorConfig requires one; prompted if omitted)")
    r.set_defaults(func=att_set_rpids)


def _ctap(exclusive=False):
    """Open the device through python-fido2's own enumeration.

    `exclusive` refuses to guess between two attached authenticators, the same
    rule `common.connect_fido` applies. It matters more here, not less: this is a
    *third* selector — on macOS the order comes from `IOHIDManagerCopyDevices`, a
    CFSet whose order Apple leaves unspecified — so a PIN write could land on one
    key while the confirmation is read back from the other (audit run-34 #13)."""
    if CtapHidDevice is None:
        die("missing dependency: python-fido2 (run `cfbk` from `nix develop`)")
    found = list(CtapHidDevice.list_devices())
    if not found:
        die("no FIDO HID device found")
    if exclusive and len(found) > 1:
        die(
            f"{len(found)} FIDO HID devices attached — this command needs exactly one, "
            "so it cannot act on the wrong device; unplug the others and retry"
        )
    ctap = Ctap2(found[0])
    if "FIDO_2_0" not in ctap.info.versions:
        die("device does not advertise FIDO2")
    return ctap


def pin_policy(args):
    ctap = _ctap(exclusive=True)
    changing = (args.min_length is not None or args.rp_id is not None
                or args.force_change or args.complexity)
    if changing:
        if not ctap.info.options.get("clientPin"):
            die("set a FIDO2 PIN before configuring its policy")
        cp = ClientPin(ctap)
        pin = resolve_pin(args, has_pin=True, required=True)
        try:
            token = cp.get_pin_token(pin, ClientPin.PERMISSION.AUTHENTICATOR_CFG)
            Config(ctap, cp.protocol, token).set_min_pin_length(
                min_pin_length=args.min_length, rp_ids=args.rp_id,
                force_change_pin=args.force_change, pin_complexity_policy=args.complexity)
        except CtapError as e:
            die_ctap_pin_error(e, cp)
        except ValueError as e:
            die(str(e))
    info = ctap.get_info()
    print(f"Minimum PIN length: {int(info.min_pin_length)} code points")
    print(f"PIN complexity policy: {'enabled' if info.pin_complexity_policy else 'disabled'}")
    print(f"PIN change required: {'yes' if info.force_pin_change else 'no'}")


def set_pin(args):
    ctap = _ctap(exclusive=True)
    has_pin = ctap.info.options.get("clientPin")
    if has_pin is None:
        die("device does not support clientPin")
    cp = ClientPin(ctap)
    new = args.new_pin
    if new is None:  # interactive: enter twice; a --new-pin is trusted as typed
        new = getpass("New FIDO2 PIN (4-63 chars): ")
        if getpass("Repeat new PIN: ") != new:
            die("PINs do not match")
    if len(new) < 4:
        die("PIN too short (min 4)")
    if has_pin:
        current = resolve_pin(args, has_pin=True, prompt="Current PIN: ", required=True)
        try:
            cp.change_pin(current, new)
        except CtapError as e:
            die_ctap_pin_error(e, cp)
        print("FIDO2 PIN changed.")
    else:
        try:
            cp.set_pin(new)
        except CtapError as e:
            die_ctap_pin_error(e, cp)
        print("FIDO2 PIN set.")
    # Re-read from the device just written, not from a fresh enumeration: the
    # second one could answer from the other key and print its state as this one's.
    print("clientPin now:", ctap.get_info().options.get("clientPin"))


def _count(meta, key):
    """A device-reported count, or "?" when the device did not send an integer.
    Never interpolate the raw CBOR value: a counterfeit authenticator returning a
    text string would put terminal escapes straight into the operator's terminal
    (the class fixed for rpId/user name in run-12, unswept here until run-33)."""
    v = meta.get(key)
    return v if isinstance(v, int) else "?"


def list_passkeys(args):
    ctap = _ctap()
    print("credMgmt:", ctap.info.options.get("credMgmt"),
          "| clientPin:", ctap.info.options.get("clientPin"))
    if not ctap.info.options.get("clientPin"):
        die("no FIDO2 PIN set — set one first (cfbk fido set-pin)")
    cp = ClientPin(ctap)
    pin = resolve_pin(args, has_pin=True, required=True)
    try:
        token = cp.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    except CtapError as e:
        die_ctap_pin_error(e, cp)
    cm = CM(ctap, cp.protocol, token)
    meta = cm.get_metadata()
    # Coerce: `get_metadata` hands back whatever CBOR the device sent, and a
    # counterfeit one returning a text string here reached the terminal verbatim —
    # six lines above the sanitize() the rpId and user name already get. An
    # `== 0` guard also never fires for a str, so the walk below ran regardless.
    existing = _count(meta, CM.RESULT.EXISTING_CRED_COUNT)
    remaining = _count(meta, CM.RESULT.MAX_REMAINING_COUNT)
    print(f"\ndiscoverable credentials: {existing}  (free slots: {remaining})")
    if existing == 0:
        print("  → none. An SSH `-O resident` key would show here.")
        return
    for rp in cm.enumerate_rps():
        rp_id = rp[CM.RESULT.RP].get("id")
        print(f"\nRP: {sanitize(rp_id)}")
        for cred in cm.enumerate_creds(rp[CM.RESULT.RP_ID_HASH]):
            user = cred[CM.RESULT.USER]
            cid = cred[CM.RESULT.CREDENTIAL_ID]["id"]
            name = user.get("name") or user.get("displayName") or user.get("id")
            print(f"   user={sanitize(name)}  credId={cid.hex()[:24]}…")


# --- org attestation (vendor 0x41 subcommands 0x09-0x0B) ---------------------
# Provisions the P-256 enterprise key for U2F and classical FIDO2 attestation
# instead of the per-device self-signed cert. The private key crosses the wire
# ChaCha20-Poly1305-wrapped on the same MSE channel the seed backup uses.

ATT_IMPORT, ATT_CLEAR, ATT_STATE = 9, 10, 11


def _att_scalar(path):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    key = load_pem_private_key(open(path, "rb").read(), None)
    if not isinstance(key.curve, ec.SECP256R1):
        die(f"attestation key must be P-256 (got {key.curve.name})")
    return key.private_numbers().private_value.to_bytes(32, "big")


def _att_chain(path):
    data = open(path, "rb").read()
    if b"-----BEGIN" in data:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        certs = x509.load_pem_x509_certificates(data)
        return b"".join(c.public_bytes(Encoding.DER) for c in certs)
    return data  # already concatenated DER


def att_import(args):
    import os

    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    from .backup import _die_pin_required, _gated, _vendor, mse_handshake
    from .common import connect_fido

    scalar, chain = _att_scalar(args.key), _att_chain(args.chain)
    if len(chain) > ATT_CHAIN_MAX:
        die(f"chain too large ({len(chain)} B, max {ATT_CHAIN_MAX})")
    dev, cid = connect_fido(exclusive=True)
    pin = resolve_pin(args, has_pin=device_has_pin(dev, cid))
    key, aad = mse_handshake(dev, cid)
    nonce = os.urandom(12)
    blob = nonce + ChaCha20Poly1305(key).encrypt(nonce, scalar, aad)
    print("touch the device (BOOTSEL) to authorise the import…", file=sys.stderr)
    st, _ = _vendor(dev, cid, _gated(ATT_IMPORT, {1: blob, 2: chain}, dev, cid, pin))
    _die_pin_required(st)
    if st != 0:
        die(f"import failed: {st:#x}")
    print("P-256 org attestation installed. An installed PQ identity takes priority for FIDO2 EA.")


def att_clear(args):
    from .backup import _die_pin_required, _gated, _vendor, mse_handshake
    from .common import connect_fido

    dev, cid = connect_fido(exclusive=True)
    pin = resolve_pin(args, has_pin=device_has_pin(dev, cid))
    mse_handshake(dev, cid)
    print("touch the device (BOOTSEL) to remove the attestation…", file=sys.stderr)
    st, _ = _vendor(dev, cid, _gated(ATT_CLEAR, None, dev, cid, pin))
    _die_pin_required(st)
    if st != 0:
        die(f"clear failed: {st:#x}")
    print("P-256 org attestation removed. PQ records are unchanged.")


def att_set_rpids(args):
    from .common import connect_fido
    from .lock import _config_vendor

    # The device has no read path for this list, so an accidental empty argv would
    # clear it with nothing to compare against afterwards: make the clear explicit.
    if bool(args.rp_id) == args.clear:
        die("give the rp ids to allow, or --clear to remove them all")
    if len(args.rp_id) > MAX_EA_RPIDS:
        die(f"{len(args.rp_id)} rp ids, max {MAX_EA_RPIDS} (the device refuses the whole list)")
    dev, cid = connect_fido(exclusive=True)
    pin = resolve_pin(args, has_pin=device_has_pin(dev, cid), required=True)
    st = _config_vendor(dev, cid, pin, CONFIG_EA_RPIDS, rp_ids=list(args.rp_id))
    if st == 0x28:
        die("device refused the list as too long (CTAP2_ERR_KEY_STORE_FULL)")
    if st != 0:
        die(f"set-rpids failed: {st:#x}")
    if args.clear:
        print("enterprise rp list cleared ✓ — type-1 EA now qualifies no RP")
    else:
        print(f"enterprise rp list set ✓ — {len(args.rp_id)} RP(s) get type-1 EA")
        print("(enterpriseAttestation must also be enabled by the managed platform)")


def _org_attestation(m):
    """`{installed, chain_unusable, chain_sha256?}` from an ATT_STATE answer. The
    device hashes only a chain it reads back whole (vendor.rs `att_state`), so an
    installed key without a hash has a chain enterprise attestation cannot use."""
    installed = bool(m.get(1))
    chain = m.get(2) if installed else None
    att = {"installed": installed, "chain_unusable": installed and not chain}
    if m.get(3):
        att["pq_records"] = True
    if chain:
        att["chain_sha256"] = chain.hex()
    return att


def att_status(args):
    from .backup import _vendor
    from .common import connect_fido

    dev, cid = connect_fido()
    st, m = _vendor(dev, cid, {1: ATT_STATE})
    if st != 0:
        die(f"status failed: {st:#x}")
    att = _org_attestation(m)
    if att.get("pq_records"):
        print("PQ records present. Check `cfbk fido attestation pq status`. The status below covers P-256 only.")
    if not att["installed"]:
        print("org attestation : not installed" if att.get("pq_records") else
              "org attestation : not installed (self-signed device cert in use)")
    elif not att["chain_unusable"]:
        print(f"org attestation : installed\nchain hash      : {att['chain_sha256']}")
    else:
        print("org attestation : installed\n"
              f"chain           : missing, unreadable or over the {ATT_CHAIN_MAX}-byte cap\n"
              "EA fallback     : device certificate, no `ep` flag (registrations fail while\n"
              "                  the chain is unreadable, and on bcdDevice < 0x0A6A)\n"
              "repair          : re-import key and chain with `cfbk fido attestation import`,\n"
              "                  or drop the key with `cfbk fido attestation clear`")
