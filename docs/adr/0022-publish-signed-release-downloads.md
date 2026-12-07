# ADR-0022: Publish signed release downloads on GitHub

## Status

Accepted. Supersedes the "no download link" part of
[ADR-0012](0012-ad-hoc-signed-macos-installer.md); its installer build and
ad-hoc signature still apply.

## Context

ADR-0012 kept the macOS installer off the internet for two reasons. A
downloaded DMG is quarantined, and Gatekeeper refuses an un-notarized app
until the user clears the flag. An ad-hoc signature also says nothing about
who built the app, so a user who cleared the flag on a download had no way to
know it was ours.

[ADR-0021](0021-hybrid-post-quantum-release-signatures.md) removes the second
reason. `SHA256SUMS` now carries an Ed25519 and an ML-DSA-65 signature, the
public keys are pinned in the repository and in the security reference, and
OpenSSL 3.5 or newer can check both without our tool. Building from source
remains the only other way to get the app, and few users can do that,
especially on Windows and Android.

## Decision

We publish each release on the repository's GitHub releases page: the macOS
DMG, the Windows installer, the Linux tarball, the Android APK, `SHA256SUMS`
and both signature files. The repository is public, so anyone can download
and verify a release without an account. 0.4.0 is the first release
published this way.

The documentation tells users to verify the signatures before installing,
and only then to clear the macOS quarantine flag
([HOW_TO](../HOW_TO.md#install-a-copied-build)).

## Consequences

Users can install without a Go toolchain and can check that a download is
the one the maintainer signed.

macOS users still see Gatekeeper's "damaged" dialog on a downloaded DMG and
have to use right-click, Open or `xattr -d com.apple.quarantine`. Windows
SmartScreen warns about the unsigned installer. Both stay until the project
has an Apple Developer ID and an Authenticode certificate.

Clearing the quarantine flag is safe only after the signatures verify. A user
who skips that step trusts the release page alone, which is the gap ADR-0012
was worried about.

The private release keys are now in active use, so losing or leaking them has
a real cost; HOW_TO describes the offline backup and what a key change
requires.

## Alternatives considered

- Keep building from source as the only install path. It protects users from
  unverified downloads but leaves out almost everyone who cannot build a CGO
  Fyne app, and the signed checksums already address the verification
  problem.
- Wait for a Developer ID and notarization. That needs a paid membership the
  project does not have, and notarization would not cover Windows, Linux or
  Android.
