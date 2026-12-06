# ADR-0006: XChaCha20-Poly1305 for vault encryption

## Status

Accepted

## Context

The vault must be encrypted with authentication, not encryption alone. An
attacker with write access to the file should not be able to flip bits in the
ciphertext, truncate the credential list, or roll the KDF parameters back to a
weaker profile without the tampering being detected on open.

Two properties drove the cipher choice.

The first is nonce safety. Every save re-seals the whole vault under the same
derived key. With a 96-bit nonce, generating nonces randomly makes collision
probability a quantity we would have to reason about and bound; with a
192-bit nonce it is negligible for any realistic number of saves, and random
generation is unconditionally safe. Nonce reuse under a stream cipher is
catastrophic — it leaks the XOR of two plaintexts and breaks authentication —
so removing the need to track a counter across processes and devices removes an
entire class of implementation error.

The second is uniform performance without hardware acceleration. The product
targets five platforms including mobile. AES is fast where AES-NI exists and
markedly slower, and more prone to cache-timing side channels, in software
where it does not.

## Decision

We encrypt the vault with XChaCha20-Poly1305 via
`golang.org/x/crypto/chacha20poly1305` (`chacha20poly1305.NewX`), using a
256-bit key from Argon2id, a 192-bit (24-byte) nonce drawn from `crypto/rand`
for every seal, and the container's full public header as associated data.

Each save generates a fresh nonce. The salt and derived key are retained for
the lifetime of an unlocked session; the nonce never is.

## Consequences

Random nonce generation is safe without any counter, persisted state, or
cross-device coordination. This matters directly for the eventual sync feature,
where two devices could otherwise seal concurrently with the same counter.

Authentication covers the header as associated data, so the format version,
algorithm identifiers, Argon2 costs, salt, and lengths cannot be modified or
downgraded without failing authentication.

ChaCha20 is a software stream cipher with no data-dependent table lookups, so
performance is consistent and cache-timing resistant across platforms with no
hardware dependency.

The cost is ecosystem familiarity: AES-GCM is what most auditors and compliance
regimes expect to see, and XChaCha20-Poly1305 is not FIPS 140 approved. If
Password manager ever needs FIPS validation, this decision has to be revisited, and
that revision would require a new format version rather than a swap.

Authentication failure is reported as a single generic error. The
implementation deliberately does not distinguish a wrong password from
tampering, because the distinction is an oracle and is not actionable for the
user.

## Alternatives considered

**AES-256-GCM.** The default expectation, hardware-accelerated on modern
desktops, FIPS approved. Rejected on nonce width: its 96-bit nonce makes random
generation a probability argument we would have to defend, and its software
performance and side-channel profile are worse on hardware without AES-NI,
which includes plausible mobile targets.

**AES-256-GCM-SIV.** Nonce-misuse resistant, which addresses the main
objection. Rejected as a less common primitive with a more complex
implementation surface, for a benefit that a 192-bit random nonce already
provides more simply.

**ChaCha20-Poly1305 (the 96-bit-nonce IETF variant).** Same cipher and same
performance characteristics, but reintroduces exactly the nonce-width problem
that motivated the choice. The X variant costs nothing here.

**Encrypt-then-MAC with separate primitives.** Composing a cipher and a MAC by
hand is a well-known source of implementation error, and offers no advantage
over a vetted AEAD construction.
