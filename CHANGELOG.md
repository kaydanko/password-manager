# Changelog

All notable changes to Password manager are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Because Password manager stores data that cannot be regenerated, every entry that
affects the on-disk vault format is called out explicitly under **Vault
format**.

## [Unreleased]

### Added

- Biometric unlock on Android 11 and newer (Android build 0.2.0, versionCode
  2). Off by default; when turned on, the vault's derived key, never the
  master password, is sealed by an Android Keystore key that works only after
  a strong fingerprint or face check (`BiometricPrompt`, `BIOMETRIC_STRONG`)
  and is destroyed when the phone's enrolled fingerprints or faces change.
  The app then says biometric unlock was turned off and, after the master
  password, offers to turn it back on. A phone without a strong sensor,
  without anything enrolled, or older than Android 11 gets a modal with the
  reason, a button to the enrollment settings where that helps, and a note
  about vendor app locks. The new texts follow the phone's language
  (Ukrainian or English). See ADR-0018.
- The Android APK declares one permission, `USE_BIOMETRIC`, and the packaging
  script refuses any other. It adds the Java bridge as `classes2.dex` and
  re-signs with the same gomobile debug certificate as 0.1.0, pinned by
  SHA-256, so the update installs over an existing copy and keeps its vault.

- A way out of a forgotten master password. The unlock screen now offers
  **Forgot your master password?**, which explains that the vault cannot be
  decrypted without it and then leads to a screen that erases the vault and
  its backup and creates a new empty one. Nothing is erased until a new master
  password is submitted there, and any enrolled Touch ID key — which only ever
  opened the erased vault — is removed with it. Previously this state was a
  dead end: the unlock screen was the only reachable screen and no password
  would ever open the vault again.
- `FileStore.Destroy` and `VaultService.Reset`, the storage and application
  halves of that flow.
- An automatic Touch ID check at launch. Starting the app on an existing vault
  with a key enrolled now raises the biometric prompt on its own instead of
  waiting for the button to be pressed. The button stays as the way back after
  a cancelled or failed check, and the prompt is armed once per launch: later
  unlock screens — after the inactivity timer, after a manual lock — do not
  raise it, because a vault that just locked itself asking for a fingerprint
  is the opposite of what the user asked for.
- **Quit now** on the unlock screen, for closing the app immediately rather
  than waiting out the clipboard and lock countdowns. It clears the clipboard,
  locks the vault, and exits without asking, which is safe from that screen
  because a locked vault has nothing unsaved.

### Changed

- On Android the soft keyboard no longer stays over the vault after it is
  opened. Unlocking or creating the vault with the keyboard's Enter key, or
  with a fingerprint while the password field had focus, left the keyboard up
  until something else was tapped; opening the vault now releases focus.
- Input surfaces — text entries, dropdowns, checkboxes, radio marks, slider
  tracks — are now a translucent white veil instead of a tint mixed from the
  palette base. The old tint landed within one 8-bit level of the panel behind
  it, so a field was invisible unless focused. White at a low alpha lifts a
  field off whatever it sits on while taking its hue from that surface, so
  fields stay inside the chosen scheme's colour family on every palette.
- Application, window, interface, executable, and installer icons now all
  derive from `logo-app.png`; the in-app mark uses a transparent derivative so
  it sits directly on the interface without the icon's dark plate. `make icon`
  regenerates every platform-specific copy, not only `assets/Icon.png`, so they
  cannot drift apart.
- Text no longer runs off the edge of a modal or the window. Values that can
  be arbitrarily long — a generated password, a URL, a username, a record
  title — wrap onto as many lines as they need, and fixed-height rows (list
  items, rail categories) cut them with an ellipsis instead of overflowing.
  At the maximum length the generator's password was previously drawn as one
  unbreakable line that ran past the dialog and could not be read at all.
- The Security & Backup screen folds its two columns into one when the window
  is too narrow to hold both. At the minimum window size the settings column —
  auto-lock, screen capture, backup — used to sit off the right edge.
- The rail's search field is labelled **Search items** rather than "Search
  vault". There is one vault and it is already open; what the field narrows is
  the list of records beside it.

## [0.1.0] - 2026-07-26

First release. A local-first desktop password manager with no account, no
network access, and no telemetry.

### Added

**Vault and cryptography**

- PMV1 authenticated vault container: Argon2id v1.3 key derivation and
  XChaCha20-Poly1305 authenticated encryption, with the full public header
  authenticated as associated data so KDF parameters cannot be downgraded.
- Bounded Argon2id parameters (19,456–262,144 KiB memory, 2–6 iterations,
  1–16 lanes, combined work capped at 786,432 KiB-iterations) validated before
  allocation, so a crafted container cannot exhaust memory or CPU.
- Fresh random 192-bit nonce per seal and a fresh salt per session, drawn from
  `crypto/rand`.
- Two fuzz targets over container parsing and opening.
- A golden compatibility fixture built by a standalone program rather than by
  the current seal path, so an encoder and decoder cannot drift together
  undetected.

**Storage**

- Crash-safe publication: exclusive temp file, fsync, atomic handle-relative
  rename, and directory fsync where the platform supports it.
- SHA-256 revision compare-and-swap that fails a stale writer before
  publication and preserves its unsaved state.
- One persistent root-scoped OS lock (`flock` / `LockFileEx`), immune to
  filesystem case and Unicode normalization aliases.
- Encrypted previous-revision backup, re-sealed under the new key during a
  master-password change so the old password opens neither file.
- Distinct partial-failure errors (`ErrPartialPublication`,
  `ErrDurabilityUncertain`) instead of a single opaque write error.
- `os.Root` confinement rejecting path traversal, symlinks, non-regular files,
  and reserved names; `0600` files inside a `0700` root on POSIX platforms.

**Application**

- Vault lifecycle (create, open, lock, discard-and-lock) with a key-only
  unlocked session that never retains the master password.
- Credential add, update, delete, and case-insensitive search over non-secret
  fields, applied to a validated candidate snapshot so a rejected mutation
  cannot leave an unsaveable dirty vault.
- Strict vault JSON decoding that rejects unknown fields and trailing data.
- Credential IDs validated as 128-bit lowercase hex.
- Transactional master-password change that persists under the new key before
  adopting it, leaving the old session usable if the write fails.

**Password generator**

- `crypto/rand` only, with rejection sampling to avoid modulo bias.
- Configurable length and character classes, guaranteed inclusion of each
  selected class, ambiguous-character exclusion, and a cryptographic shuffle.

**Desktop interface**

- Create, unlock, and lock flows with masked master-password fields.
- Searchable split list and detail view, credential editor, and generator
  dialog.
- Security settings for master-password change, inactivity locking, and
  clipboard clearing.
- Conditional clipboard clearing that wipes only when the clipboard still
  holds the value Password manager wrote, compared by digest.
- Auto-lock on inactivity and on the app leaving the foreground, clearing the
  key, decrypted records, clipboard, and presented secrets.
- Centralized overlay ownership and a lifecycle generation token, so a slow
  unlock completing after a background event cannot re-expose a locked vault.
- Immediate save after each mutation, rolling back the in-memory change if the
  save fails.
- Custom dark theme built only from packaged Fyne resources.
- Isolated, fail-closed QA launch mode with a separate application ID.

**Engineering**

- Architecture fitness tests that parse every source file, including
  platform-specific files excluded by build constraints on the current host,
  and fail on layering violations, UI-framework leakage, `math/rand` use,
  third-party imports in the domain layer, and `unsafe` in the security core.
- Twelve Architecture Decision Records covering the toolkit choice, layering,
  cryptography, container format, publication protocol, session model,
  clipboard behavior, and distribution.
- CI running tests, race detector, vet, staticcheck, govulncheck, both fuzz
  targets, native GUI builds on three operating systems, and non-GUI
  cross-builds for six target platforms, with all actions pinned to commit
  SHAs.
- macOS packaging producing a universal (arm64 + x86_64), ad-hoc signed `.app`
  in a drag-to-install `.dmg`.

### Vault format

- Introduces PMV1. There is no previous format, so no migration applies. A
  container whose format version is greater than 1 is reported as unsupported
  rather than as corruption.

### Known limitations

- The macOS installer is ad-hoc signed, not Developer ID signed or notarized,
  so a copy transferred between machines is quarantined by Gatekeeper. See
  [ADR-0012](docs/adr/0012-ad-hoc-signed-macos-installer.md).
- Go `string` values cannot be reliably zeroized, so credential fields clear
  by reference rather than by guaranteed physical erasure. Keys, salts, and
  plaintext byte buffers are overwritten.
- On Windows, atomic visibility is guaranteed but crash durability is not, and
  directory ACLs are inherited rather than rewritten.
- The multi-process concurrency guarantee covers cooperative same-user
  processes; a same-UID process that deliberately removes the internal lock
  file mid-operation is outside the threat model.
- Desktop layout only, with a minimum content size of 960x680. No mobile or
  small-screen layout.
- No sync, browser extension, import/export, biometric unlock, TOTP, or
  master-password recovery.
- Not independently audited.

[Unreleased]: https://github.com/syntrope/password-manager/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/syntrope/password-manager/releases/tag/v0.1.0
