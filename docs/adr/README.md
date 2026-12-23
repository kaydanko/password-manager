# Architecture Decision Records

An Architecture Decision Record (ADR) captures one architecturally significant
decision, the forces that shaped it, and the consequences the project accepted
by making it. The value of the record is not the decision itself, which is
visible in the code, but the reasoning and the rejected alternatives, which are
not.

These records are written so a reader can reconstruct *why* Password manager looks
the way it does without reading the whole codebase, and so a future change can
be evaluated against the original forces rather than guessed at.

## Conventions

- One decision per record, numbered sequentially and never renumbered.
- A record is immutable once **Accepted**. A changed decision gets a new
  record that supersedes the old one; the old record stays for the history.
- Status is one of **Proposed**, **Accepted**, **Superseded by ADR-NNNN**, or
  **Deprecated**.
- Every record states its consequences honestly, including the negative ones.

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-go-and-fyne-for-one-codebase.md) | Go and Fyne for one multiplatform codebase | Accepted |
| [0003](0003-clean-architecture-layering.md) | Clean Architecture layering with inward dependencies | Accepted |
| [0004](0004-executable-architecture-fitness-functions.md) | Enforce the dependency rule with executable fitness functions | Accepted |
| [0005](0005-argon2id-key-derivation.md) | Argon2id for master-password key derivation | Accepted |
| [0006](0006-xchacha20poly1305-vault-encryption.md) | XChaCha20-Poly1305 for vault encryption | Accepted |
| [0007](0007-pmv1-authenticated-container.md) | PMV1 versioned container with an authenticated header | Accepted |
| [0008](0008-atomic-publication-with-revision-cas.md) | Atomic publication with revision CAS and a root lock | Accepted |
| [0009](0009-key-only-unlocked-session.md) | Keep a derived key, never the master password | Accepted |
| [0010](0010-conditional-clipboard-clearing.md) | Clear the clipboard only when we still own it | Accepted |
| [0011](0011-application-names-storage-value-types.md) | Application names storage value types | Accepted |
| [0012](0012-ad-hoc-signed-macos-installer.md) | Ship an ad-hoc signed macOS installer | Accepted; "no download link" superseded by ADR-0022 |
| [0013](0013-biometric-unlock.md) | Touch ID unlock stores the vault key, not the master password | Accepted |
| [0014](0014-exclude-window-from-screen-capture.md) | Exclude the window from screen capture | Accepted |
| [0015](0015-duress-decoy-vault.md) | Use a separately encrypted vault for duress unlock | Accepted |
| [0016](0016-acoustic-duress-alert.md) | Encrypt acoustic duress alerts to a paired listener | Accepted; encryption superseded by ADR-0020 |
| [0017](0017-android-phone-shell-and-lifecycle.md) | Use an explicit Android phone shell and lifecycle policy | Accepted |
| [0018](0018-android-biometric-bridge.md) | Android biometric unlock through a Java bridge in classes2.dex | Accepted |
| [0019](0019-android-release-key-rotation.md) | Sign the Android APK with a release key rotated from the gomobile key | Accepted |
| [0020](0020-pma2-hpke-psk-duress-alert.md) | Seal duress alerts with HPKE in PSK mode (PMA2) | Accepted |
| [0021](0021-hybrid-post-quantum-release-signatures.md) | Sign release manifests with Ed25519 and ML-DSA-65 | Accepted |
| [0022](0022-publish-signed-release-downloads.md) | Publish signed release downloads on GitHub | Accepted |
| [0023](0023-entropy-pool-over-system-csprng.md) | Mix supplementary entropy into generated passwords | Accepted |

## Template

```markdown
# ADR-NNNN: Title

## Status
Accepted

## Context
The forces at play: requirements, constraints, and what made a decision necessary.

## Decision
What was decided, in the active voice.

## Consequences
What becomes easier, what becomes harder, and what risk was accepted.

## Alternatives considered
Each rejected option and the specific reason it lost.
```
