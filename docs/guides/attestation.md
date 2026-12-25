# Enterprise attestation (org provisioning)

This guide covers FIDO. For a corporate PIV issuer, follow
[PIV attestation](piv.md#attestation). F9 has its own management key,
certificate and reset rules.

## Ordinary registration

By default, `makeCredential` returns packed **self attestation**. The credential
key signs `authData ‖ clientDataHash`. The two fields in `attStmt` are `sig`
and `alg`, the exact COSE identifier in the credential public key. For example,
a request that selects ESP384 (`-51`) gets `alg: -51` even though ES384 (`-35`)
uses the same curve. There is no `x5c` chain for a relying party such as Keeper
to validate. Self attestation proves possession of the credential key and
provides no certificate of device origin.

| Credential | COSE identifiers | Packed statement |
|---|---|---|
| ECDSA | `-7`, `-9`, `-35`, `-51`, `-36`, `-52`, `-47` | Self |
| ML-DSA-44 and ML-DSA-65 | `-48`, `-49` | Self |
| Composites with ML-DSA-44 or ML-DSA-65, including ML-DSA-44 + Ed25519 | `-54`, `-55`, `-56`, `-58` | Self |
| Standalone Ed25519 | `-8`, `-19` | Basic for Windows Hello compatibility |
| ML-DSA-87 and ML-DSA-87 + P-384 | `-50`, `-57` | Basic to keep the response within the 7,609-byte CTAPHID limit |

The table describes defaults for the enabled algorithms. With
[`pqc-self-attestation`](fido2.md#verify-a-post-quantum-registration),
`-50` and `-57` also self-attest. Large registrations can fail with `0x15`
before storage. Standalone Ed25519 still uses the device certificate.

In **basic attestation**
the device key signs the same data with ES256 (`alg: -7`). Its `x5c` leaf is a
per-device P-256 certificate derived from the seed at first boot (subject
`C=XX, O=cfb-Key, OU=Authenticator Attestation, CN=cfb-Key FIDO2`). U2F
registration uses the same certificate by default. A valid request carrying
`enterpriseAttestation` follows the enterprise rules below.

When the platform sends `attestationFormatsPreference: ["none"]` and the
device does not perform enterprise attestation, the response has `fmt: "none"`
and an empty statement. OpenSSH before 10.0 tries to verify a certificate-free
statement with `fido_cred_verify_self()`, which fails for an empty statement.
Ed25519 self attestation also broke `ed25519-sk` enrollment through Windows
Hello ([issue #26](https://github.com/cofob/cfb-Key/issues/26)).

The per-device certificate is a stable identifier. Two relying parties
that receive the same leaf can link registrations. The self-signed leaf
has no trust anchor, so `attestationRootCertificates` in the metadata
statement stays empty.

An organization can replace that device cert with its
**own attestation key and certificate chain**, so its relying parties can
verify "this credential was created on one of *our* keys". This is the CTAP 2.1
enterprise-attestation (EA) feature.

This page is for the team that provisions fleet keys. If you do not work for an
org that has provisioned yours, it is a no-op: nothing here changes how an
unprovisioned key behaves, and EA is never served unless a managed platform
explicitly asks for it.

For the experimental [ML-DSA-44 enrollment flow](#enroll-a-post-quantum-enterprise-key),
the device generates the key. Use the `pq` subcommands for that flow.
The P-256 import and U2F instructions below apply to the conventional signer.
`cfbk fido attestation status` and `clear` cover only the P-256 identity.
Use `cfbk fido attestation pq status` to check for a PQ leaf. When both
identities are present, authorized FIDO2 EA uses the PQ leaf. U2F still
uses the P-256 configuration.

## The key + chain model

Two pieces of state make up an org attestation, stored separately on the device:

| Stored as | Holds | Sealing |
|---|---|---|
| `EF_ATT_KEY` (`0xCE10`) | the org attestation **P-256 private scalar** | kbase-sealed, exactly like the master seed |
| `EF_ATT_CHAIN` (`0xCE11`) | the **DER certificate chain**, leaf first (`count ‖ (len ‖ der)*`) | public material, stored plain |

The key signs each attestation; the chain is what relying parties walk back to
your CA. The leaf's public key must match the imported scalar. The device does
not check this (framing only), so a key/chain mismatch surfaces as your own
relying party's first signature-verification failure, not an import error.

## Provisioning

Generate an attestation CA and a leaf however your PKI does it. The leaf's
subject public key must be the P-256 point of the private key you import; only
**P-256 (secp256r1)** keys are accepted. `cfbk` rejects any other curve before
it touches the device.

```sh
# host-side, with your PKI:
#   org-att.pem    P-256 private key (PEM)
#   org-chain.pem  leaf cert first, then intermediates, then (optionally) the CA
cfbk fido attestation import --key org-att.pem --chain org-chain.pem [--pin …]
cfbk fido attestation status
```

`--chain` takes a PEM bundle (concatenated `-----BEGIN CERTIFICATE-----`
blocks) or already-concatenated DER. Limits, enforced host-side and again in
firmware:

| Limit | Value |
|---|---|
| Curve | P-256 only |
| Chain size | ≤ 2132 bytes total |
| Certs in chain | ≤ 4 |

**Give each device its own key.** The key is sealed like the master seed, so an
attack that reads a device's OTP ([threat model](../threat-model.md)) opens it,
and a key the whole fleet shares would then attest any authenticator as one of
yours. Issue every device its own leaf under your CA.

`status` is ungated and prints whether a chain is installed plus the
SHA-256 of the packed chain (so you can confirm a device carries the chain you
issued it, without moving any secret):

```sh
$ cfbk fido attestation status
org attestation : installed
chain hash      : 9f2c…
```

A chain the device cannot read back whole has no hash to show. `status` then
says the chain is missing, unreadable or over the cap. Enterprise registrations
fall back to the device certificate
([below](#what-changes-once-a-chain-is-installed)), or fail while the chain
cannot be read. Re-import the key and chain, or clear the key, to repair it.

To roll back to the factory self-signed cert:

```sh
cfbk fido attestation clear [--pin …]
```

## What changes once a chain is installed

- **makeCredential with `enterpriseAttestation` 2** (platform-managed, sent by
  managed platforms) returns a full attestation: signature by the org key, `x5c` =
  your chain (leaf first), and the `ep` response flag (`true`). **Level 1**
  (vendor-facilitated) does the same, but only for a relying party on the device's
  [enterprise RP list](#who-gets-vendor-facilitated-type-1-ea) — which is empty
  until you write it, so a level-1 request from an unlisted RP gets the ordinary
  per-device attestation and no `ep`.
- **U2F / CTAP1 registration** attests with the chain's **leaf** instead of the
  self-signed device cert (classic batch attestation: a U2F response carries
  exactly one certificate, so only the leaf travels).
- **Ordinary makeCredential** follows the [algorithm table](#ordinary-registration).
  Installing an org chain alone never enables enterprise attestation.

The chain has to read back whole to be used for enterprise attestation. A build
before 0.4.11 could store one past the cap above, and it now reads back cut. An
EA request over such a chain gets the per-device basic attestation and no `ep`
flag, since the org attestation is the one the device cannot give. Re-import the
chain within the cap to restore it. Up to bcdDevice `0x0A69` that registration
failed with `CTAP1_ERR_OTHER`.

The org key itself is held to the same rule. One that is stored but will not open
on this device (sealed on another) gives the same per-device attestation and no
`ep`. A key the flash could not read fails the registration with
`CTAP1_ERR_OTHER` for the host to retry, as an unreadable chain does. Up to
bcdDevice `0x0A78` both got the per-device attestation *with* `ep`, as if no org
key were installed. U2F registration holds its batch attestation to the same
rule: an unreadable org key answers `6581` (`MEMORY_FAILURE`, what an unreadable
signature counter answers there) for the host to retry, and one that will not
open gives the device certificate. Up to bcdDevice `0x0A87` an unreadable key
gave the device certificate too, a registration attested by the wrong key for good.

### Without an org chain (the default)

The table assumes packed attestation. When EA is disabled, any
`enterpriseAttestation` field returns `INVALID_PARAMETER`. When EA is
enabled, only levels 1 and 2 are valid. Other values, including 0, return
`INVALID_OPTION`.

| EA level | Without org key | With org key |
|---|---|---|
| (absent) | [Ordinary registration](#ordinary-registration) | [Ordinary registration](#ordinary-registration) |
| 1 — vendor-facilitated, RP **listed** | basic, device cert, `ep` flag | full org attestation |
| 1 — vendor-facilitated, RP **not listed** | basic, device cert, no `ep` flag | basic, device cert, no `ep` flag |
| 2 — platform-managed | basic, device cert, `ep` flag | full org attestation |

Without an org key every level present answers with the same per-device basic
attestation; what an EA request adds is the org chain and the `ep` response
flag. The device key and that self-signed cert are the same pair U2F register
uses.

## Enabling EA on the device (`enableEnterpriseAttestation`)

Importing the key is **not** enough. A `makeCredential` with the EA field is
honored only after `enableEnterpriseAttestation` (CTAP 2.1
`authenticatorConfig`, subcommand `0x01`) has been issued. cfb-Key has no `cfbk`
command for this. It is the **managed platform's** job (the OS/MDM/browser
stack that drives EA), and it requires an `acfg` pinUvAuthToken, i.e. a FIDO PIN
must be set. `getInfo` reports the current state in the `ep` option, which the
firmware mirrors straight from `EF_EA_ENABLED`:

```sh
# python-fido2, the same library `cfbk` uses:
python3 - <<'PY'
from fido2.hid import CtapHidDevice
from fido2.ctap2 import Ctap2
info = Ctap2(next(CtapHidDevice.list_devices())).info
print("ep =", info.options.get("ep"))   # True once enableEnterpriseAttestation ran
PY
```

`enableEnterpriseAttestation` **persists across power cycles**. It is
written to flash (`EF_EA_ENABLED`), as CTAP 2.1 specifies. It is cleared only by
`authenticatorReset` (see below).

## Who gets vendor-facilitated (type 1) EA

Level 2 applies to **every** relying party the moment EA is enabled. Level 1 is
narrower by design: the spec leaves it to the vendor to say which RPs qualify, so
cfb-Key keeps a **list of relying parties on the device** and honors a level-1
request only for one of them. The list holds up to **8** entries, is stored as
`sha256(rpId)` (`EF_EA_RPIDS`), and is **empty on a device that has never been
told otherwise** — including one upgraded from an older firmware. Until you write
it, level 1 qualifies nobody, which is exactly how cfb-Key behaved before the list
existed.

```sh
cfbk fido attestation set-rpids sso.corp.example vpn.corp.example
cfbk fido attestation set-rpids --clear
```

Each write **replaces** the whole list — there is no add or remove, and no read
path: the device never hands the list back, so keep your own copy of what you
sent. More than 8 ids is refused outright (`CTAP2_ERR_KEY_STORE_FULL`) and the
previous list stays in place; nothing is ever silently truncated. The ids travel
as text and are hashed on the device, so the stored form cannot disagree with
what makeCredential compares against.

Authorization is the same as `enableEnterpriseAttestation`: an `acfg`
pinUvAuthToken, i.e. a FIDO PIN, and no touch. The list alone grants nothing —
with EA disabled, every level-1 request is still rejected outright — so the touch
that guards the seed would buy nothing here. Each write lands in the
[audit journal](audit.md) as `CFG_EA_RPIDS`, with the new entry count as its aux.

Under the hood it is `authenticatorConfig` (`0x0D`) subCommand `vendorPrototype`
(`0xFF`), vendorCommandId `0x0e6841934e719be7`, rpIds at subCommandParams key 4 —
specified in [protocol.md](../protocol.md) for third-party tools.

## Transport and gating

The P-256 private scalar crosses USB ChaCha20-Poly1305-wrapped on the same
ephemeral-ECDH channel ([MSE handshake](seed-backup.md#mechanics-for-the-curious):
P-256 ECDH → HKDF-SHA256 → ChaCha20-Poly1305) the seed backup uses. The chain
is public certificate material and travels in the clear, MAC-covered by the PIN
token like every subcommand parameter.

Import (`0x09`) and clear (`0x0A`) are gated exactly like a seed move:
**channel + PIN (when one is set) + physical touch**. On this board the touch
is the BOOTSEL button ([build.md](../build.md)). On a device with **no** PIN the
import asks for a second, named confirmation first ("Replace attestation
identity?"): the PIN half of the gate is waived in that state, and one generic
touch should not hand over the identity every later U2F registration signs with.
`status` (`0x0B`) is ungated;
the chain it returns is public. Both mutations land in the
[audit journal](audit.md) (`ATT_IMPORT` / `ATT_CLEAR`), and so does an
`enableEnterpriseAttestation` (`CFG_EA`).

```sh
cfbk fido attestation import …    # → "touch the device (BOOTSEL) to authorise…"
cfbk fido attestation clear …     # → "touch the device (BOOTSEL) to remove…"
```

On the device the key is sealed under the same kbase arms as the master seed.
The seal tag records which arm wrapped it, so importing **before or
after** the OTP burn both stay loadable. Burn the
[OTP master key](../production.md) *before* importing and the sealed attestation
key is rooted in fuses, not just flash ([otp-fuses.md](../otp-fuses.md)).

## Reset semantics

`authenticatorReset` wipes FIDO user state, but the org provisioning splits
across that line:

| State | Survives `authenticatorReset`? |
|---|---|
| `EF_ATT_KEY` (org key) | **yes**: org-provisioned device identity, not user data |
| `EF_ATT_CHAIN` (chain) | **yes** |
| `EF_EA_ENABLED` (the enable flag) | **no**: wiped with PIN, credentials, counter |
| `EF_EA_RPIDS` (the type-1 RP list) | **no**: wiped with the flag it serves |

So a factory reset leaves the org attestation installed but **switches EA off**
and forgets who qualified for level 1: the managed platform must re-issue
`enableEnterpriseAttestation`, and an administrator must re-send the RP list,
before level-1 EA fires again. The reset itself is recorded in the audit journal. Removing the key
and chain is the explicit, gated `attestation clear`. Nothing else clears them.

## Privacy note

A shared org chain links credentials to the organization across its
relying parties. The platform must request EA and the device must have
it enabled. In ordinary registration, only standalone Ed25519 and the
two ML-DSA-87 variants expose the per-device leaf.

## Enroll a post-quantum enterprise key

This opt-in experiment needs a build with `pqc-attestation`, a Client PIN,
a managed RP and an issuer with ML-DSA-44 support. Start with an ES256
credential to keep the response inside ordinary CTAPHID. The device creates
a distinct ML-DSA-44 key. Its private seed stays in a sealed slot. Only the
issuer holds the CA key. U2F, PIV and classical enrollment are unchanged.
If both enterprise identities are installed, an eligible FIDO2 request uses
ML-DSA-44. Clearing only the PQ identity restores the configured P-256 signer.
An unlisted RP asking for level 1 never receives either organization's leaf.

1. Authenticate the device and operator through your inventory process.
   Have the issuer send 32 fresh random bytes as `challenge.bin`. On a
   host connected to the intended test key, run the following command and
   confirm generation on the key.

   ```sh
   cfbk fido attestation pq request --challenge challenge.bin --out request.cbor
   ```

2. Give the public CBOR file to the issuer. Check the [proof format](../protocol.md#ml-dsa-enterprise-enrollment)
   against the outstanding challenge, then consume the challenge once.
   Proof of possession alone cannot establish that the board is genuine
   or running approved firmware. Issue one DER or PEM leaf directly from
   the trusted CA. Use the packed subject profile, CA=false, an ML-DSA-44
   subject key and ML-DSA-44 signature. Keep the DER at most 4,044 bytes.
   Inspect the issued certificate before proceeding.
3. Install the leaf. Before opening the device, `cfbk` checks the validity
   period against the host clock and requires one nonempty C, O, CN and OU.
   The OU must be `Authenticator Attestation`. Verify the issuer separately.
   Expect two separate confirmations for staging and
   activation within two minutes. Configure type 1 only for named RPs.

   ```sh
   cfbk fido attestation pq install --cert leaf.der
   cfbk fido attestation pq status
   cfbk fido attestation set-rpids login.example
   ```

4. Enable enterprise attestation through the managed platform as described
   above. Type 2 relies on the platform to authorize disclosure. Installation
   alone does not enable EA. Require `ep=true` on the direct CTAP result,
   a packed `alg=-48` statement, and a valid signature over the registration.
   Validate the leaf against a separately provisioned CA. Check issuer,
   validity, constraints, subject, key usage and the AAGUID extension if
   present. Apply your own inventory and revocation policy. Never take
   the trust anchor from the registration.

### Rotation and recovery

Repeat enrollment with a fresh challenge. A new request replaces the
pending key. The current identity remains usable until the complete new
record is committed. A failed transfer needs a fresh install from the
first fragment. After an interrupted activation, check status and perform
a fresh registration against the expected issuer and leaf before retiring
the previous trust entry. Status only reports record presence. An error
during cleanup can occur after activation.

`authenticatorReset` keeps the organization identity, disables EA and
clears the RP list. Remove the PQ identity explicitly with
`cfbk fido attestation pq clear`. This also removes pending key material.
Before [offboarding](fleet.md), clear these records while the Client PIN
is still available. A pending key alone blocks offboarding even when
`pq status` reports no active certificate. Check `cfbk fido attestation status`
for the separate PQ records indicator on firmware `0x0C06` and later.
The separate P-256 configuration and EA enablement are unchanged. Where
EA is still allowed the conventional signer can be selected again. An RP
requiring ML-DSA must enforce that requirement on every new enrollment.
Removing the device certificate does not revoke prior credentials at RPs.
A per-device leaf can link registrations, so limit disclosure to managed RPs.

### Test a fully post-quantum path

A PQ credential plus an issued ML-DSA statement can exceed the standard HID
limit. Use `pqc-long-attestation` only with a [matching test client](../emulator/firmware-tests.md#attestation-profiles).
Verify a fresh ML-DSA login after the pinned CA, leaf and registration
signature have all passed. A browser, platform authenticator or standard
HID reader may refuse or truncate the extended registration. Keep this
private experiment off deployed keys.

## Troubleshooting

- `attestation key must be P-256 (got …)`: the `--key` PEM is the wrong curve.
  The `import` command needs a secp256r1 organization key.
- `chain too large (… B, max 2132)`: trim the bundle. You rarely need the root
  CA in `x5c`; leaf + one intermediate is usually enough, and the leaf alone is
  all U2F can carry.
- `device requires a PIN — pass --pin` (status `0x36`): import/clear are gated;
  set a FIDO PIN first (`cfbk fido set-pin`) and pass it.
- A registration unexpectedly self-attests. Check whether the
  platform sent `enterpriseAttestation`. If EA is disabled, a request with
  that field fails. Check `options.ep` and have the managed platform
  re-enable EA if a reset cleared it.
- `import failed: 0x33` (`PIN_AUTH_INVALID`): the PIN was wrong, or its token
  lacked the `acfg` permission. Re-run with the correct `--pin` (do not guess,
  wrong attempts burn PIN retries).
- The import hangs at "touch the device...": the physical touch never arrived.
  Press the BOOTSEL button while the prompt is up, then it completes.
