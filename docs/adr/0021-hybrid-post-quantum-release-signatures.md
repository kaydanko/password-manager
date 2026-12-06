# ADR-0021: Sign release manifests with Ed25519 and ML-DSA-65

## Status

Accepted

## Context

Desktop releases are published with a `SHA256SUMS` file and nothing else. A
checksum list proves only that a download matches the list. Whoever can
change the release page, the hosting account or the connection to it can
replace both, and the macOS build is only ad-hoc signed
([ADR-0012](0012-ad-hoc-signed-macos-installer.md)) while the Windows
installer is unsigned. So there is no signature a person can check against a
key they already trust.

Adding one with Ed25519 or RSA alone would leave a gap that a large quantum
computer closes with Shor's algorithm: given the public key, it recovers the
private key and signs anything. Unlike encrypted data, a signature cannot be
attacked in advance by recording it, so the risk starts only when such a
computer exists, but a key published today is expected to verify releases for
years.

The vault already uses symmetric cryptography only and needs no change for
quantum reasons ([plans/post-quantum.md](../plans/post-quantum.md)). The
release signature is therefore the first place where the project needs a
post-quantum algorithm.

Constraints:

- `docs/AI_RULES.md` rule 1 forbids inventing cryptographic constructions,
  including a home-made composite signature format.
- Someone without Go should still be able to verify a release.
- The app's Go floor is 1.26.5. `crypto/mldsa` (FIPS 204) arrived in the
  standard library in Go 1.27.
- No signing secret may enter the repository or CI.

## Decision

Sign the exact bytes of `SHA256SUMS` twice, with an Ed25519 key and an
ML-DSA-65 key, and publish two detached signatures:
`SHA256SUMS.ed25519.sig` and `SHA256SUMS.mldsa65.sig`. A manifest is valid
only if both signatures verify.

- The tool is `build/releasesign`, a separate Go module (`go 1.27.1`) using
  only the standard library: `crypto/ed25519`, `crypto/mldsa`, `crypto/x509`.
  The app's module and floor are unchanged, and the shipped binary contains
  no signing code.
- Public keys are PKIX PEM, private keys PKCS #8 PEM, signatures raw bytes.
  OpenSSL 3.5 and newer verify them with `openssl pkeyutl -verify -rawin`; a
  test checks this whenever a suitable `openssl` is on the path.
- ML-DSA signs in the default hedged mode with an empty context string, which
  is what OpenSSL verifies by default. The keys sign nothing but release
  manifests.
- The public keys are committed in `build/releasesign/keys/` and their
  SHA-256 fingerprints listed in `docs/SECURITY.md`. `sign` refuses private
  keys that do not match those pins, and verifies its own output.
- The private keys stay outside the repository, by default in
  `~/.config/syntrope/keys/release-signing`, readable only by the owner. The
  tool refuses a private key file other users can read, and `keygen` never
  overwrites a key.
- `tests/architecture_test.go` allows `crypto/ed25519` in the tool only in
  files that also import `crypto/mldsa`, so the Ed25519 half cannot be used
  alone without failing the build.

## Consequences

A forged release now needs both a broken Ed25519 key and a broken ML-DSA-65
key. A quantum computer breaks the first; nothing known breaks the second.
A flaw found in the young ML-DSA implementation still leaves Ed25519, which is
why the scheme is hybrid rather than ML-DSA alone.

Verification is opt-in. The app has no self-update, so a person who installs
without checking gets nothing from this. The how-to guide documents the
check, and the release notes should link it.

The project now holds two more long-lived secrets. Losing them means new keys
and new pins, announced through a channel people already trust; leaking them
lets the holder sign a release that verifies until the pins change. There is
no revocation mechanism.

ML-DSA-65 signatures are 3,309 bytes and public keys 1,952, which does not
matter for a file published once per release.

The tool's CI step and `make releasesign-check` need Go 1.27, which CI's
`stable` toolchain provides.

## Alternatives considered

**SLH-DSA (FIPS 205) instead of ML-DSA.** Hash-based and the most
conservative choice, but neither the Go standard library nor circl v1.6.1
implements it, and a new dependency for the release tool alone is not worth
it. Revisit if Go adds it.

**ML-DSA-44 or ML-DSA-87.** ML-DSA-65 is NIST security category 3, the
middle set. 44 saves bytes nobody needs; 87 adds size for a margin the
threat does not ask for.

**A composite signature format** (one key and one signature blob holding
both). IETF composite ML-DSA is still a draft, OpenSSL does not verify it
yet, and a home-made format violates rule 1. Two independent standard
signatures give the same AND property.

**circl's `sign/mldsa`.** Already a dependency and works on Go 1.26, but the
standard library implementation is the one Go maintains and validates.
Using it costs only the separate module.

**Raise the app's Go floor to 1.27.** Simpler, but it would change the
supported toolchain of the shipped app for the sake of a build tool.

**Minisign, signify or GPG.** Classical signatures only.

**Sign each artefact instead of the manifest.** More files with the same
guarantee; the manifest already binds every artefact by SHA-256.
