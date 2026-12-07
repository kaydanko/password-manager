# Post-quantum coverage plan

Date: 2026-12-06

Status: phases 0 and 1 are implemented (AI rule 11, the quantum allowlist in
`tests/architecture_test.go`, `build/releasesign` and
[ADR-0021](../adr/0021-hybrid-post-quantum-release-signatures.md)). The
release keys were generated on 2026-12-06 and their public halves are pinned
in `build/releasesign/keys/`. Release 0.4.0 (2026-12-07, tag `v0.4.0`) is
the first whose `SHA256SUMS` carries both signatures; the repository is
still private, so only people with access can download and verify it.
Phase 2 waits for Android tooling.

## Goal

Be able to mention post-quantum protection in the product description and
have every word of it hold up under review. That needs two things: post-quantum
algorithms wherever the app uses public-key cryptography that a quantum
computer would break, and a description that says exactly which parts are
covered and how.

Adding ML-KEM or ML-DSA where there is no public-key cryptography to replace
does not count. It adds code and risk, and anyone who reads the code will see
that it protects nothing.

## Where things stand in 0.3.0

Shor's algorithm breaks RSA, elliptic-curve Diffie-Hellman and elliptic-curve
signatures. Grover's algorithm only speeds up brute force on symmetric keys and
hashes to about the square root, so a 256-bit key keeps about 128-bit security.
Every cryptographic use in the app, sorted by that:

| Use | Algorithms | Quantum exposure | Action |
| --- | --- | --- | --- |
| Vault key from master password (PMV1) | Argon2id v1.3, 256-bit output | Grover only; each guess is still a full 64 MiB Argon2id run | None |
| Vault encryption (PMV1, primary and decoy) | XChaCha20-Poly1305, 256-bit key, 192-bit nonce | Grover only, about 128-bit | None |
| Previous-revision `.backup` | Same PMV1 container | Same | None |
| Biometric vault key, macOS | Keychain item (symmetric at rest) | Grover only | None |
| Biometric vault key, Windows | DPAPI (AES-256 at rest) | Grover only | None |
| Biometric vault key, Android | Keystore AES-256-GCM key, `BIOMETRIC_STRONG` | Grover only | None |
| Password generator, salts, nonces, IDs | `crypto/rand` | None | None |
| Acoustic duress alert (PMA2) | HPKE `mode_psk`, DHKEM(X25519) + 256-bit pairing secret | X25519 falls to Shor; the pairing secret does not | Keep, see below |
| Android APK signature | RSA-4096, v1/v2/v3 with rotation lineage | Signatures can be forged once a large quantum computer exists | Phase 2 |
| Desktop release artefacts | Published SHA-256 checksums, macOS ad-hoc signature, no Windows signature | Checksums are only as trustworthy as the page that publishes them | Phase 1 |
| Network, sync, sharing, export | Not implemented | None today | Phase 3 rules |

What this means:

1. The vault, its backups and every stored key already rely on symmetric
   cryptography only. There is no public key in the vault path for Shor's
   algorithm to break, so "harvest now, decrypt later" does not apply to a
   stolen `vault.pmv`. PMV1 does not need a new version for quantum reasons.
2. The only public-key cryptography in the product itself is the acoustic
   alert. PMA2 already mixes a 256-bit pairing secret into HPKE, so a recording
   stays closed after X25519 is broken unless the pairing code also leaks
   (RFC 9180 §9.1; §9.1.3 calls the quantum property plausible but unproven).
3. The real classical-only gap is distribution: who signed the binary the
   user runs. That is a signature problem, so the fix is ML-DSA, not ML-KEM.

## Facts this plan relies on

Checked on 2026-12-06:

- NIST published FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)
  in August 2024.
- NIST IR 8547 became final on 27 October 2026
  ([csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final)).
  Secondary summaries report quantum-vulnerable public-key algorithms as
  deprecated after 2030 and disallowed after 2035, with AES, SHA-2 and SHA-3
  still approved. Confirm against the PDF before quoting dates publicly.
- Go standard library, checked in `$GOROOT/api`:
  - Go 1.24 added `crypto/mlkem` (ML-KEM-768 and ML-KEM-1024);
  - Go 1.26 added `crypto/hpke`, including `MLKEM768X25519()` (X-Wing, from
    draft-ietf-hpke-pq, codepoint `0x647a`). Its public API has base mode
    only, no PSK mode;
  - Go 1.27 added `crypto/mldsa` (ML-DSA-44/65/87);
  - `crypto/tls` offers `X25519MLKEM768` by default.
- circl v1.6.3 (already a dependency) has HPKE with `KEM_XWING` and PSK mode,
  plus `sign/mldsa` and `sign/slhdsa`.
- Android 17 adds hybrid "PQC APK Signing": a classical key paired with an
  ML-DSA key, still verifiable by older devices through the classical
  signature, and the old classical key cannot simply be reused
  ([Android 17 features](https://developer.android.com/about/versions/17/features)).
  Parameter sets and the `apksigner` version are not on that page yet.

## Phase 0: claims, policy and a guard (no format change)

1. Settle the wording of the description (see "What the description may say").
2. Add a post-quantum rule to `docs/AI_RULES.md` and `docs/SECURITY.md`: any
   new public-key key establishment uses a hybrid ML-KEM-768 + X25519 KEM
   (HPKE `MLKEM768X25519` or X-Wing); any new signature that protects users is
   hybrid Ed25519 + ML-DSA-65; a classical-only exception needs an ADR, as
   ADR-0020 did for the alert.
3. Turn the rule into an architecture fitness test (ADR-0004 style): outside
   `internal/cryptography`, imports of `crypto/ecdh`, `crypto/ecdsa`,
   `crypto/ed25519`, `crypto/rsa`, `golang.org/x/crypto/nacl/box`,
   `golang.org/x/crypto/curve25519` and circl's classical KEMs fail the build;
   inside it, each such import is listed with the ADR that allows it. That
   keeps the public claim true as the code grows.
4. Rename the "Quantum computers" section of `docs/SECURITY.md` into a
   per-component table like the one above, so the description can link to it.

## Phase 1: post-quantum signed desktop releases

The app has no self-update, so this protects people who verify a download.
It is also the first place where the project uses a NIST post-quantum
algorithm, which makes "signed with ML-DSA" a literal statement.

1. Generate two release keys offline: Ed25519 and ML-DSA-65. Store them like
   the Android release key (ADR-0019), never in the repository or CI.
2. Add a small signing and verification tool in its own Go module under
   `build/releasesign/`, so the app keeps its Go 1.26.5 floor while the tool
   uses Go 1.27 `crypto/mldsa`. It signs `SHA256SUMS` twice, writing
   `SHA256SUMS.ed25519.sig` and `SHA256SUMS.mldsa65.sig`. Verification
   succeeds only if both signatures verify. Two separate signatures over the
   same file avoid inventing a composite format (AI_RULES rule 1).
3. Publish both public keys and their fingerprints in `SECURITY.md`, in the
   repository and in the release notes, so a forged release page cannot swap
   them unnoticed.
4. Document verification with the tool, and with OpenSSL 3.5+ if the key and
   signature encoding allow it.
5. ADR-0021 records the choice. ML-DSA-65 matches NIST category 3; SLH-DSA is
   the more conservative hash-based option, but the standard library does not
   offer it.

## Phase 2: hybrid Android APK signing

1. When `apksigner` documents self-managed hybrid signing, generate an
   ML-DSA-65 key plus a new classical key and rotate to that hybrid identity
   from the current release key through the existing v3 lineage, so 0.3.x
   installs update in place.
2. Extend `build/android/package.sh` checks: the APK must carry the hybrid
   block, and the lineage must still chain to the pinned certificates.
3. Update the threat model honestly: Android 17+ verifies the ML-DSA half;
   older versions still rely on RSA, and Android 5.0 to 8.1 still on the old
   gomobile v1/v2 signature.

Until Android publishes the tooling, this phase waits. Do not hand-craft the
signing block.

## Phase 3: rules for features that do not exist yet

Network sync, sharing, import/export and device-to-device transfer are on the
"not implemented" list. Each is where post-quantum key establishment matters
most, because their traffic or files can be recorded today and decrypted
later. Build them post-quantum from the first version:

| Future feature | Required design |
| --- | --- |
| Encrypted export or backup protected by a password | Symmetric, same as PMV1 (Argon2id + XChaCha20-Poly1305). ML-KEM adds nothing here |
| Transfer of a vault to another device, or export to a device key | HPKE base mode with `MLKEM768X25519` from `crypto/hpke` |
| Sharing an entry with another person, emergency access | Hybrid KEM as above, plus hybrid Ed25519 + ML-DSA-65 identity signatures |
| Sync server | TLS 1.3 with `X25519MLKEM768` required, never disabled; the vault stays end-to-end encrypted with PMV1; device enrolment uses the hybrid KEM |

If a phase 3 feature ships, the description can then name ML-KEM for that
feature.

## The acoustic alert stays on PMA2

A post-quantum KEM does not fit the channel. An X-Wing ciphertext is 1,120
bytes and an ML-KEM-768 ciphertext 1,088, against a 97-byte record that must
play twice within three seconds at 1,200 baud. Moving to circl's
`KEM_XWING` with PSK mode would keep the construction standard but multiply
playback time about twelve times. PMA2's quantum resistance comes from the
256-bit pairing secret, and the documentation already says so with the RFC's
caveat. Revisit only if the modem gets roughly ten times faster or the
receiver gains a second, faster channel.

## What not to do

- Do not wrap the PMV1 key or vault in ML-KEM, or add a "post-quantum layer"
  to the vault. There is no public key to protect, so it would be decoration
  and a new place for bugs.
- Do not write a custom KEM combiner or composite signature format; use HPKE
  KEM IDs and two independent signatures.
- Do not raise the vault to a 512-bit key or switch ciphers for quantum
  reasons; 256-bit symmetric keys are already the recommended margin.
- Do not use "quantum-proof", "unbreakable" or "military-grade".

## What the description may say

Now, with no code change:

> Your vault is encrypted with 256-bit symmetric cryptography only
> (Argon2id and XChaCha20-Poly1305). It contains no public-key cryptography
> that a quantum computer could break, so a copied vault file stays protected
> against "harvest now, decrypt later" attacks.

and, for the alert:

> Duress alerts use HPKE with a 256-bit pairing secret, so a recording cannot
> be read even if the receiver's X25519 key is later broken.

Accurate short form: "quantum-resistant vault encryption". Avoid
"post-quantum encryption" as a headline before phase 1: readers take it to
mean the NIST post-quantum algorithms, which the app does not use yet.

After phase 1:

> Releases are signed with ML-DSA (FIPS 204) alongside Ed25519.

After phase 2: "Android builds carry a hybrid ML-DSA signature, verified on
Android 17 and newer."

After a phase 3 feature: name ML-KEM (FIPS 203) for that feature only.

Every public sentence links to the component table in `docs/SECURITY.md`.

## Open decisions

1. Is the headline "quantum-resistant" acceptable now, or does the
   description need the literal words "post-quantum cryptography", which
   means waiting for phase 1?
2. Phase 1 key custody: offline machine only, or a hardware token? Go's
   `crypto/mldsa` keys cannot live on most current tokens.
3. Which phase 3 feature comes first, if any: device-to-device transfer is
   the smallest one that would put ML-KEM inside the app itself.
