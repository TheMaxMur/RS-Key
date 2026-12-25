# Seed backup — BIP-39 / SLIP-39

Hardware-wallet-style backup of the FIDO master seed. The 32-byte seed is
exported once and rendered as words. Later it can resurrect your deterministic
FIDO identity on a fresh board. Every non-resident credential (`ssh
ed25519-sk` keys, classic 2FA registrations) derives from the seed. After a
restore the same key files and registrations keep working.

**Not covered** (sealed to the chip, not derivable from the seed): resident
passkeys, OpenPGP keys, PIV keys, OATH accounts, OTP slots.

## Two ways to stay recoverable

Seed backup is one strategy. A **primary + backup device pair** is the other.
They are complementary:

- **Back up the seed** (this page): one identity, kept recoverable by its
  mnemonic. Restore it onto a replacement board to resurrect the *same*
  credentials. Simple, but it is a single secret, and resident passkeys / PIV /
  OpenPGP don't come back.
- **Primary + backup pair** ([backup-key.md](backup-key.md)): two independent
  keys with *different* seeds, both registered on every account. Lose one and the
  other already works. No restore, no shared secret to leak. The cost is
  registering both keys everywhere (and enrolling resident passkeys on each).

Many people do both: two devices *and* a written mnemonic for each.

## Export (once, at setup)

```sh
cfbk backup export --scheme bip39                       # 24 words
# or Shamir shares — any 2 of 3 reconstruct:
cfbk backup export --scheme slip39 --threshold 2 --shares 3
```

Gates, all enforced by the firmware: an encrypted transport channel, a
**touch**, the FIDO **PIN** (when set), and the **setup window** (below).
Write the words on paper. The host that runs the export sees the seed, so do
this on a machine you trust.

```sh
cfbk backup finalize        # seals the export window — typed confirmation
cfbk backup status
```

After `finalize`, normal firmware commands refuse export until a factory reset
creates a new seed. This blocks later host commands from re-exporting it. It
is not a guarantee against raw-flash rewriting: the open
[legacy-import downgrade](../limitations.md#flash-storage) can remove the
finalized flag while preserving the existing seed. Lost words cannot be
re-exported through the supported interface, so keep enough recovery shares.

When a device PIN is configured, export also asks for it on the trusted display,
even if a host clientPIN is set. Use current `cfbk` or `cfbk-tui`: every export
names its MSE public key, and a clientPIN authorization also authenticates it.
Older clients are refused for a missing handshake reference or an invalid MAC;
no automatic downgrade is attempted.
If a previous tool stopped after MSE and left the channel busy, `cfbk` clears
that abandoned channel and retries once. Recovery changes no stored seed and
asks for no PIN or touch. If the channel is busy again, close other tools using
the key before retrying.

![Seed-backup export window — a device starts with No seed; first boot or a factory reset provisions a seed and Opens the export window, during which cfbk backup export works given touch and the FIDO PIN/UV; cfbk backup finalize moves it to Finalized, where export is refused; a factory reset regenerates a new seed and reopens a fresh window](../images/seed-backup-window.svg)

## Restore (onto any cfb-Key board)

```sh
cfbk backup restore --scheme bip39          # prompts for the 24 words
# or: --scheme slip39                      # prompts for ≥ threshold shares
```

Touch + PIN gated. The incoming seed is re-sealed under the *destination*
device's own root. A restored board is cryptographically indistinguishable
from the original for every derived credential. Restore overwrites the
destination's auto-generated seed (it warns; a fresh board loses nothing).

After restoring: your `~/.ssh/id_*_sk` files log in again, 2FA
registrations answer again. Resident passkeys do not come back, so re-enroll
those.

## The TUI

`cfbk-tui` has the same export/restore/finalize flows interactively (BIP-39
only; SLIP-39 stays in the CLI), with the seed phrase revealed on-screen and
zeroized after.

## Mechanics (for the curious)

The seed crosses USB only inside an ephemeral encrypted channel: P-256 ECDH →
HKDF-SHA256 → ChaCha20-Poly1305, fresh nonce per message. The mnemonic
encodings are entirely host-side. BIP-39 (24 words) and SLIP-39 (Shamir
T-of-N) both encode the same raw 32 bytes, so either reconstructs the seed.
The setup-window flag lives with the seed's lifecycle: cleared when a seed is
generated (first boot, factory reset), set by `finalize`.
