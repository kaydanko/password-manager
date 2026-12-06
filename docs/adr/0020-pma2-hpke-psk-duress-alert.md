# ADR-0020: Seal duress alerts with HPKE in PSK mode (PMA2)

## Status

Accepted. Supersedes the record encryption, pairing, and wire format of
[ADR-0016](0016-acoustic-duress-alert.md), and reverses its rejection of a
shared symmetric alert key. The trigger policy, the two-record event, the FSK
profile, and the delivery limits of ADR-0016 still apply.

## Context

The acoustic alert is the only part of Password manager that uses public-key
cryptography. PMA1 sealed each record with `nacl/box.SealAnonymous` to the
listener's X25519 public key. Its confidentiality rests entirely on the
elliptic-curve discrete-log problem, which Shor's algorithm solves on a large
enough quantum computer. The alert is played aloud, so anyone nearby can
record it. Someone who keeps that recording and the listener's public key
could decrypt it later, once such a computer exists ("harvest now, decrypt
later"). What it would reveal is small (a timestamp, an event ID, and a stable
device ID), but the device ID links every alert from the same phone, and the
timestamp shows when the person was under pressure.

The vault itself does not have this problem. Argon2id and
XChaCha20-Poly1305 are symmetric: Grover's algorithm at most halves their
effective key length, and 256-bit keys keep a wide margin. The vault format
therefore stays as it is, and this record is only about the alert.

Constraints:

- The record must still fit in 97 bytes, so the whole two-record event plays
  in well under the three-second deadline.
- `docs/AI_RULES.md` forbids inventing cryptographic constructions; the
  change has to use a reviewed, standardised scheme.
- No receiver exists yet, so the wire format can change without a
  compatibility mode.
- No network code and no new permission.

## Decision

Seal each record with HPKE (RFC 9180) in `mode_psk`, suite
DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305, through
`github.com/cloudflare/circl/hpke` v1.6.1. The PSK is a 32-byte pairing
secret that the listener generates at random and shows together with its
public key as one 64-byte pairing code. The sender stores that code.

- `info` is `passwordmanager PMA2 duress alert`, `psk_id` is
  `passwordmanager PMA2 pairing secret`, and the 7-byte wire header is the
  associated data.
- The magic becomes `PMA2` and both the wire and the inner semantic version
  become 2. HPKE's overhead (32-byte `enc` plus 16-byte tag) equals the
  anonymous box's 48 bytes, so the sealed value stays 90 bytes and the record
  97.
- The `internal/cryptography` wrapper checks the PSK itself: exactly 32 bytes
  and not all zeroes, and a non-empty `psk_id`. circl v1.6.1's
  `verifyPSKInputs` compares the mode with `modeBase | modeAuth` and
  `modePSK | modeAuthPSK`, which are bitwise ORs rather than lists, so it does
  not validate PSK inputs for `mode_psk`. It is checked against the RFC 9180
  A.2.2 test vector.
- A stored PMA1 public key is removed when the alert card is shown, and the
  person is asked to pair again. Pasting a 43- or 44-character PMA1 key is
  refused with the same request.
- The pairing code is treated as a secret in the interface: a masked entry,
  never filled from storage, cleared after pairing, wiped on lock.

## Consequences

Decrypting a recorded alert now needs both the listener's private key and the
pairing secret. RFC 9180 §9.1 states that PSK-mode secrecy holds unless both
are compromised, so a future quantum attack on X25519 alone does not open a
recording. Its §9.1.3 adds that this property against a quantum adversary is
plausible but not proven; the documentation repeats that caveat rather than
claiming post-quantum security.

A successful `Open` also shows the receiver that the sender held the pairing
secret. Random people with only the public key can no longer forge an alert.
Holders of the pairing code still can, and a recorded alert can still be
replayed until the receiver deduplicates it; it does not identify which
paired device sent it.

The sender now stores a secret. Fyne preferences are an unencrypted file in
the user's profile, so malware or anyone with access to that file can read
the pairing code. With it they can forge alerts, and with a broken public key
also decrypt recorded ones. The vault, the master password, and the vault key
are not affected. This is the cost ADR-0016 avoided, accepted here because
the gain (recordings that survive a broken public key) only exists if the
sender holds a symmetric secret.

The binary gains circl's HPKE package. No PMA1 receiver can read PMA2, and a
PMA1 pairing must be redone.

## Alternatives considered

**Keep PMA1.** Rejected: every recording of an alert would become readable
to whoever first runs Shor's algorithm against X25519.

**ML-KEM (FIPS 203) or a hybrid X25519 + ML-KEM KEM.** Rejected for this
channel: an ML-KEM-768 ciphertext alone is 1,088 bytes, about eleven times the
current record. At 1,200 baud that pushes one event far past the three-second
playback bound and makes acoustic delivery much less reliable.

**A custom construction: X25519, then HKDF over the shared secret and the PSK,
then an AEAD.** It would work and fit the same size, but it is exactly the
kind of home-made composition `docs/AI_RULES.md` rule 1 forbids. HPKE's PSK
mode is the standardised, analysed version of the same idea.

**Symmetric-only encryption with the pairing secret.** Rejected: it would
drop the public-key layer, so anyone who reads the sender's preference file
could decrypt recordings at once, quantum computer or not. HPKE PSK mode
needs both secrets.

**Sign alerts with a stable sender key.** Still rejected for the reasons in
ADR-0016, and a classical signature would not resist a quantum forger
either.
