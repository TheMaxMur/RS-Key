# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 cfb-Key contributors

"""The known-divergence allow-list for the cfb-Key ↔ YubiKey differential.

`diff.py` compares two device snapshots field by field. Most fields must match;
the ones that legitimately differ between cfb-Key and a genuine YubiKey are
declared here as *rules*, so a real fidelity gap (an unexplained diff) stands out
from an expected one. Each rule is a spec, not a blindfold: it says *how* the two
sides are allowed to differ, and flags a `RULE_VIOLATION` if the divergence
itself drifts (the firmware changed, or this list went stale).

Rule kinds, first match wins (list order = most specific first):

- `Ignore`      — drop the field (per-device randomness: key material, GUIDs, salts).
- `Tolerance`   — a live/capacity counter; any value is fine (retries, occupancy).
- `ExpectDiff`  — assert each side matches its own pattern; the diff is expected
                  but pinned, so a drift on either side is a RULE_VIOLATION.
- `Superset`    — a set field; cfb-Key may add elements, but must not *lack* one the
                  real key has (except an explicit `exclude` set, e.g. U2F_V2).
- (no rule)     — differ ⇒ `UNEXPECTED` (a fidelity gap); equal ⇒ `MATCH`.
"""
import fnmatch
import re

# Sentinel for a canonical key present in only one snapshot.
MISSING = "<missing>"

# Result buckets diff.py sorts every field into.
MATCH = "MATCH"
ALLOWED = "ALLOWED"
RULE_VIOLATION = "RULE_VIOLATION"
UNEXPECTED = "UNEXPECTED"


def _scalar(v):
    """Canonical string form for pattern matching. Lists collapse to a sorted,
    comma-joined form so a set-valued field can be pinned by ExpectDiff too."""
    if isinstance(v, (list, tuple)):
        return ",".join(sorted(str(x) for x in v))
    return str(v)


class Rule:
    kind = "RULE"

    def __init__(self, reason):
        self.reason = reason

    def classify(self, real, cfbk):
        """Return (bucket, detail). Overridden per kind."""
        raise NotImplementedError


class Ignore(Rule):
    kind = "IGNORE"

    def classify(self, real, cfbk):
        return ALLOWED, "ignored"


class Tolerance(Rule):
    kind = "TOLERANCE"

    def classify(self, real, cfbk):
        return (MATCH if real == cfbk else ALLOWED), None


class ExpectDiff(Rule):
    kind = "EXPECT_DIFF"

    def __init__(self, real, cfbk, reason):
        super().__init__(reason)
        self._real = re.compile(real) if real else None
        self._cfbk = re.compile(cfbk) if cfbk else None

    def classify(self, real, cfbk):
        if real == cfbk:
            return MATCH, None  # no divergence to explain — the pins are moot
        ok_real = self._real is None or bool(self._real.search(_scalar(real)))
        ok_cfbk = self._cfbk is None or bool(self._cfbk.search(_scalar(cfbk)))
        if ok_real and ok_cfbk:
            return ALLOWED, None
        bad = []
        if not ok_real:
            bad.append(f"real={real!r} !~ /{self._real.pattern}/")
        if not ok_cfbk:
            bad.append(f"cfbk={cfbk!r} !~ /{self._cfbk.pattern}/")
        return RULE_VIOLATION, "; ".join(bad)


class CfbKeyExtra(Rule):
    """A member cfb-Key advertises that the reference may lack: allowed while the
    reference lacks it. Once the reference carries it too, a difference is a gap
    in cfb-Key — not a stale pin blaming the reference, which ExpectDiff would say."""
    kind = "CFBK_EXTRA"

    def classify(self, real, cfbk):
        if real == cfbk:
            return MATCH, None
        if real == MISSING:
            return ALLOWED, None
        return UNEXPECTED, "the reference carries this member too"


class Superset(Rule):
    kind = "SUPERSET"

    def __init__(self, reason, exclude=()):
        super().__init__(reason)
        self.exclude = frozenset(exclude)

    @staticmethod
    def _as_set(v):
        if v is MISSING:
            return set()
        if isinstance(v, (list, tuple, set)):
            return set(v)
        return {v}

    def classify(self, real, cfbk):
        missing = (self._as_set(real) - self._as_set(cfbk)) - self.exclude
        if not missing:
            return ALLOWED, None
        return UNEXPECTED, f"cfb-Key lacks {sorted(missing)}"


# A dotted firmware version, as ykman prints one and `normalize.mgmt_deviceinfo` joins it.
_VERSION = r"^\d+\.\d+\.\d+$"


# ── The allow-list ──────────────────────────────────────────────────────────
# Ordered; the first glob (fnmatch, case-sensitive) that matches a canonical
# dotted path wins. Keep the most specific paths above the broad globs.

RULES = [
    # ── per-device randomness — never diff the value ───────────────────────
    ("*.pubkey", Ignore("independent keygen — public key material")),
    ("*.cert", Ignore("independent keygen — certificate bytes")),
    ("*.certSerial", Ignore("random per-cert serial")),
    ("*.fingerprint", Ignore("independent keygen — key fingerprint")),
    ("*.timestamp", Ignore("key generation timestamp")),
    ("*.guid", Ignore("random GUID")),
    ("piv.chuid", Ignore("random CHUID/CCC GUID")),
    (
        "piv.ccc",
        ExpectDiff(
            None,
            r"f000f100f200f50110",
            "cfb-Key serves a synthesized CCC; the reference card may serve none or empty",
        ),
    ),
    ("oath.deviceId", Ignore("random OATH device id / SELECT salt")),
    ("*.salt", Ignore("random salt")),
    ("otp.slot*.publicId", Ignore("Yubico-OTP public id / device serial")),

    # ── live or capacity counters — any value is acceptable ────────────────
    ("*Retries", Tolerance("live PIN/PUK/PW retry counter — never diff, never wrong-PIN")),
    ("fido.getinfo.remainingDiscoverableCredentials", Tolerance("capacity + live occupancy")),
    ("fido.credmgmt.maxPossibleRemainingResidentCredentialsCount",
     Tolerance("cfb-Key store capacity differs from YubiKey's 25")),
    ("*.remaining*", Tolerance("live remaining-capacity counter")),

    # ── version fields — cfb-Key reports FW_VERSION (default 5.8.0, as the reference) ──
    # A skew (another reference key, a `FW_VERSION=X.Y.Z` build) is free and the shape is
    # pinned, as a vanished version is a regression; each surface equalling FW_VERSION is
    # tests/*.py's check. The card-spec `openpgp.openpgp_version` (3.4 on both) has no rule.
    ("fido.getinfo.firmwareVersion",
     ExpectDiff(r"^\d+$", r"^\d+$", "getInfo 0x0E packs FW_VERSION; a skew is allowed, a missing field is not")),
    ("mgmt.version", ExpectDiff(_VERSION, _VERSION, "DeviceInfo reports FW_VERSION; a skew is allowed")),
    ("piv.piv_version", ExpectDiff(_VERSION, _VERSION, "PIV GET VERSION reports FW_VERSION; a skew is allowed")),
    ("oath.oath_version", ExpectDiff(_VERSION, _VERSION, "OATH SELECT reports FW_VERSION; a skew is allowed")),
    ("openpgp.application_version",
     ExpectDiff(_VERSION, _VERSION, "OpenPGP's vendor VERSION (INS 0xF1) reports FW_VERSION; a skew is allowed")),
    ("openpgp.gpg.card_firmware",
     ExpectDiff(_VERSION, _VERSION, "gpg-card's Card firmware line, scdaemon's YubiKey path; a skew is allowed")),

    # ── identity — expected to differ, each side pinned ────────────────────
    ("usb.serialNumber",
     ExpectDiff(None, r"cfb-key-0001",
                "cfb-Key ships a fixed USB serial string; a real YubiKey exposes none (serial is via the mgmt applet)")),
    ("usb.bcdDevice",
     # Four hex digits, not a prefix: pinning `0x08` dated the assertion to one
     # release series and it expired the day the counter reached `0x09`.
     ExpectDiff(None, r"(?i)0x[0-9a-f]{4}",
                "cfb-Key bcdDevice is an internal build counter, not a firmware version")),
    ("usb.product", ExpectDiff(None, r"(?i)yubikey", "product strings differ; cfb-Key carries 'CFBK'")),
    ("usb.manufacturer", ExpectDiff(None, None, "manufacturer string may differ")),
    # cfbk-usb's ATR_YUBIKEY (a YubiKey's, byte for byte) or ATR_CFBKEY (relabelled).
    ("ccid.atr", ExpectDiff(None, r"^(3bfd1300008131fe158073c021c057597562694b657940"
                                  r"|3bfd1300008131fe158073c021c0576366622d4b65792d)$",
                            "ATR historical bytes differ (real spells 'YubiKey')")),
    ("ccid.reader", ExpectDiff(None, None, "PC/SC reader name differs")),
    ("mgmt.serial", ExpectDiff(r"\d+", None, "serial is chip-id-derived and differs")),
    ("mgmt.formFactor",
     ExpectDiff(None, r"^1$", "cfb-Key hardcodes USB-A keychain (0x01) vs the real 5C's USB-C")),
    ("mgmt.nfcSupported", ExpectDiff(None, r"(?i)(<missing>|^0$|none)", "cfb-Key has no NFC")),
    ("mgmt.nfcEnabled", ExpectDiff(None, r"(?i)(<missing>|^0$|none)", "cfb-Key has no NFC")),
    ("fido.getinfo.aaguid",
     ExpectDiff(None, r"(?i)2479c7bf", "cfb-Key self-assigns AAGUID 2479c7bf-… (not Yubico's)")),
    ("openpgp.aid", ExpectDiff(None, None, "OpenPGP AID manufacturer + serial bytes differ")),

    # ── capacity constants — cfb-Key is larger, expected to differ ──────────
    ("fido.getinfo.maxMsgSize", ExpectDiff(None, r"^7609$", "cfb-Key maxMsgSize 7609 vs real ~1200")),
    ("fido.getinfo.maxCredentialCountInList",
     ExpectDiff(None, r"^16$", "cfb-Key allows 16 vs real 8")),
    ("fido.getinfo.maxCredentialIdLength",
     ExpectDiff(None, r"^\d+$", "credential-id box length differs; a vanished field does not")),
    ("fido.getinfo.maxSerializedLargeBlobArray",
     ExpectDiff(None, r"^4078$",
                "cfb-Key advertises its store's true per-value ceiling, cfbk_fs::MAX_VALUE_BYTES")),
    ("fido.getinfo.maxCredBlobLength", ExpectDiff(None, r"^128$", "cfb-Key 128 vs real 32")),
    # A YubiKey publishes neither 0x15 nor the 0xFF entry in 0x1F; cfb-Key implements
    # the arm, and §6.11.3 ties the two. Pinned EMPTY: the ids are 64-bit, and
    # Yubico's Android SDK fails the whole getInfo on one (issue #111).
    ("fido.getinfo.vendorPrototypeConfigCommands",
     ExpectDiff(None, r"^$",
                "cfb-Key implements vendorPrototype, so §6.11.3 needs 0x15 present; §6.4 lets it be empty")),
    ("fido.getinfo.maxRPIDsForSetMinPINLength", ExpectDiff(None, r"^8$", "cfb-Key 8 vs real 1")),

    # ── FIDO getInfo option skew (build-config), each side pinned ──────────
    # alwaysUv is a runtime toggle on BOTH keys (`ykman fido config
    # toggle-always-uv`), so neither side can be pinned without the rule going
    # stale the next time someone flips it — and makeCredUvNotRqd just mirrors it
    # (CTAP 2.1 §6.4: alwaysUv true ⇒ makeCredUvNotRqd false).
    ("fido.getinfo.options.alwaysUv",
     ExpectDiff(None, None, "alwaysUv is runtime-toggleable on both keys (and a build knob here)")),
    ("fido.getinfo.options.makeCredUvNotRqd",
     ExpectDiff(None, None, "mirrors alwaysUv, which is runtime-toggleable on both keys")),
    ("fido.getinfo.minPINLength",
     ExpectDiff(None, r"^[46]$",
                "cfb-Key's PIN floor is a build knob (strong-pin / fips-profile raise CTAP's 4 to 6)")),
    ("fido.getinfo.options.bioEnroll", ExpectDiff(None, r"(?i)<missing>", "no bio on either 5-series / cfb-Key")),
    ("fido.getinfo.options.uvBioEnroll", ExpectDiff(None, r"(?i)<missing>", "no bio on cfb-Key")),
    ("fido.getinfo.options.credentialMgmtPreview",
     ExpectDiff(None, None, "legacy preview option — presence differs by firmware era")),
    ("fido.getinfo.options.perCredMgmtRO",
     ExpectDiff(None, r"^True$",
                "CTAP 2.2 pcmr: cfb-Key hands out a persistent read-only credential-management "
                "token; whether a 5-series firmware does depends on its era")),

    # ── set-valued fields ─────────────────────────────────────────────────
    ("fido.getinfo.versions",
     Superset("cfb-Key drops U2F_V2 under alwaysUv (CTAP 2.1 §7.2.4) and the legacy FIDO_2_1_PRE, "
              "and adds FIDO_2_3 (never FIDO_2_2 — CTAP 2.3 §6.4 forbids that string)",
              exclude={"U2F_V2", "FIDO_2_1_PRE"})),
    ("fido.getinfo.extensions",
     Superset("cfb-Key extension set is a superset, less previewSign: YubiKey 5.8's "
              "signing extension, a WebAuthn draft cfb-Key does not implement",
              exclude={"previewSign"})),
    ("fido.getinfo.algorithms", Superset("cfb-Key advertises a superset (ES384/512/256K, +ML-DSA)")),
    ("fido.getinfo.attestationFormats", Superset("attestation-format set; order-insensitive")),
    # Both keys route the FIDO AID onto CCID, so both list `smart-card`; the radio is
    # the only difference left. `_scalar` sorts, hence `smart-card,usb`.
    ("fido.getinfo.transports",
     ExpectDiff(r"nfc", r"^smart-card,usb$", "cfb-Key has no radio; a real key also lists nfc")),
    # 0x1A transportsForReset and 0x1F authenticatorConfigCommands, which 5.8.0
    # advertises too: ahead of the `key_0x*` catch-all, whose real side must be absent.
    ("fido.getinfo.key_0x1a",
     ExpectDiff(r"nfc|<missing>", r"^smart-card,usb$",
                "transportsForReset: the same radio difference; a pre-5.8 reference lacks it")),
    ("fido.getinfo.key_0x1f",
     ExpectDiff(r"^(2,3|<missing>)$", r"^1,2,255,3$",
                "authenticatorConfigCommands: cfb-Key also serves enableEnterpriseAttestation "
                "(1) and vendorPrototype (0xFF)")),
    ("fido.getinfo.certifications",
     ExpectDiff(None, r"(?i)<missing>", "cfb-Key advertises no FIDO/FIPS certification levels")),

    # ── OpenPGP structural divergences ────────────────────────────────────
    ("openpgp.secureMessaging",
     ExpectDiff(None, r"(?i)(<missing>|^0$|off|false)", "cfb-Key does not implement OpenPGP secure messaging")),
    ("openpgp.algoInfo", Superset("set differences: cfb-Key adds RSA-1024 and offers no brainpoolP512r1")),

    # ── PIV structural ────────────────────────────────────────────────────
    ("piv.attestation.rootSelfSigned",
     ExpectDiff(None, r"(?i)(true|1|yes)", "cfb-Key F9 attestation CA is self-signed, not the Yubico PKI")),
    ("piv.not_before", Ignore("attestation/CHUID certificate validity date")),
    ("piv.not_after", Ignore("attestation/CHUID certificate validity date")),
    ("piv.serial", Ignore("attestation certificate serial — random per device")),
    # `ykman piv info` renders a slot only once something is loaded into it, so
    # these describe what each key was provisioned with, not what it can do.
    ("piv.issuer_dn", Ignore("provisioned slot contents, not a firmware property")),
    ("piv.subject_dn", Ignore("provisioned slot contents, not a firmware property")),
    ("piv.private_key_type", Ignore("provisioned slot contents, not a firmware property")),
    ("piv.public_key_type", Ignore("provisioned slot contents, not a firmware property")),
    ("openpgp.touch_policy", Ignore("per-key UIF, rendered only for a slot that holds a key")),

    # ── extra getInfo fields cfb-Key advertises that the reference lacks ────
    ("fido.getinfo.key_0x*", CfbKeyExtra("cfb-Key advertises a getInfo member the reference lacks")),
    ("fido.getinfo.options.ep",
     ExpectDiff(r"<missing>", None, "cfb-Key advertises the enterprise-attestation (ep) option")),
    ("fido.getinfo.options.plat",
     ExpectDiff(None, r"<missing>", "reference advertises plat=false; cfb-Key omits the default")),

    # ── management DeviceInfo TLV ──────────────────────────────────────────
    # Both the supported and the enabled masks: the real 5C carries YubiHSM Auth
    # (+extras) cfb-Key does not implement. (cfb-Key's own enabled ⊆ supported is a
    # within-device invariant, checked by cfbk-mgmt's read_config_clamps test, not
    # here — a cross-device diff can only compare the two keys.)
    ("mgmt.usb*",
     ExpectDiff(None, None, "real 5C also supports/enables YubiHSM Auth (+extras) cfb-Key lacks")),
    ("mgmt.chalRespTimeout", Ignore("challenge-response typing timeout — cosmetic; cfb-Key leaves 0")),
    ("mgmt.autoEjectTimeout", Ignore("auto-eject timeout — cosmetic")),
    ("mgmt.deviceFlags", ExpectDiff(None, r"(?i)<missing>",
                                    "a host-written config is echoed without the device-flags tag; "
                                    "unconfigured, both report 00")),
    ("mgmt.configLock", ExpectDiff(None, r"(?i)<missing>", "cfb-Key's DeviceInfo omits the config-lock tag")),
    ("mgmt.tag_0x*", Ignore("DeviceInfo tags differ between models; 0x10 is yubikit's "
                            "MORE_DATA paging flag, and only page 0 is read")),

    # ── gpg-card / OpenSC views of the same two cards ─────────────────────
    ("openpgp.gpg.serial_number", Ignore("the OpenPGP AID embeds the chip-derived serial")),
    ("openpgp.gpg.displayed_s_n", Ignore("the OpenPGP AID embeds the chip-derived serial")),
    ("openpgp.gpg.reader", ExpectDiff(None, None, "PC/SC reader name differs")),
    ("openpgp.gpg.signature_counter", Tolerance("live PSO:CDS counter")),
    ("openpgp.gpg.signature_key", Ignore("independent keygen — key fingerprint or [none]")),
    ("openpgp.gpg.encryption_key", Ignore("independent keygen — key fingerprint or [none]")),
    ("openpgp.gpg.authentication_key", Ignore("independent keygen — key fingerprint or [none]")),
    # `-O` lists every object and kv_lines is last-write-wins, so these fields name
    # whichever object each key happens to end on — not a surface a diff can pin.
    # The comparable OpenSC view is the slot/token block, left compared below.
    ("pkcs11.obj.*", Ignore("flattened PKCS#11 object dump — provisioning-dependent and order-dependent")),
    ("pkcs11.slot_description", ExpectDiff(None, None, "PC/SC reader name differs")),
    ("pkcs11.serial_num", Ignore("OpenSC derives the token serial from the random CHUID GUID")),
    ("pkcs11.uri", Ignore("embeds the token serial")),
    ("pkcs11.token_label", Ignore("OpenSC labels the token from the provisioned 9A certificate")),

    # ── ykman-rendered mirrors (the precise raw cells are authoritative) ───
    ("ykman.info.device_type",
     ExpectDiff(None, None, "cfb-Key reports model 'YubiKey 5A'; the reference is a '5C NFC'")),
    ("ykman.info.*", Ignore("ykman-rendered mirror of the precise mgmt DeviceInfo TLV")),
    ("fido.token.*", Ignore("fido2-token prose mirrors the authoritative raw getInfo cell (kept as raw evidence)")),
]


def rule_for(path):
    """The first rule whose glob matches `path`, or None."""
    for glob, rule in RULES:
        if fnmatch.fnmatchcase(path, glob):
            return rule
    return None


def classify(path, real, cfbk):
    """Bucket one canonical field. Returns a dict the report renders directly."""
    rule = rule_for(path)
    if rule is None:
        bucket = MATCH if real == cfbk else UNEXPECTED
        return {"path": path, "real": real, "cfbk": cfbk, "bucket": bucket,
                "rule": None, "reason": None, "detail": None}
    bucket, detail = rule.classify(real, cfbk)
    return {"path": path, "real": real, "cfbk": cfbk, "bucket": bucket,
            "rule": rule.kind, "reason": rule.reason, "detail": detail}
