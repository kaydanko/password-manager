# Changelog

All notable changes to Password manager are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Because Password manager stores data that cannot be regenerated, every entry that
affects the on-disk vault format is called out explicitly under **Vault
format**.

## [Unreleased]

### Added

- Generated passwords now mix supplementary entropy into the system
  generator's output. A 512-bit pool, seeded from `crypto/rand` and
  re-seeded from it for every password, absorbs CPU timing jitter, Go
  runtime and kernel statistics, temperature and battery readings on Linux
  and Android, Android motion sensors, and the timing and position of
  mouse, touch, and scroll events. Sources a device lacks are skipped, and
  collection runs in the background, so generating a password waits for
  none of them
  ([ADR-0023](docs/adr/0023-entropy-pool-over-system-csprng.md)).

### Documentation

- The README explains what the encryption protects against a quantum
  computer and links to the releases page. Releases are published there
  with signed checksums ([ADR-0022](docs/adr/0022-publish-signed-release-downloads.md),
  which supersedes the "no download link" part of ADR-0012).
- The how-to guide explains how to check a file downloaded from
  store.syntrope.app, whose names differ from those in `SHA256SUMS`.

## [0.4.0] - 2026-12-07

### Added

- Post-quantum release signatures. `build/releasesign` signs `SHA256SUMS`
  with an Ed25519 key and an ML-DSA-65 (FIPS 204) key, and a manifest
  verifies only if both signatures do, so a quantum computer that breaks
  Ed25519 still cannot forge a release. The public keys are pinned in the
  repository; OpenSSL 3.5 or newer can verify without the tool. New `make`
  targets: `release-sums`, `release-sign`, `release-verify`,
  `releasesign-check` ([ADR-0021](docs/adr/0021-hybrid-post-quantum-release-signatures.md)).
- An architecture test that fails the build when code imports RSA,
  elliptic-curve or HPKE packages outside a reviewed list, so the vault stays
  free of public-key cryptography and new features have to use hybrid
  post-quantum schemes (AI rule 11).

### Security

- `github.com/cloudflare/circl` v1.6.1 → v1.6.3 (`GO-2026-4550`) and
  `golang.org/x/net` v0.56.0 → v0.60.0 (four HTTP/2 advisories), with the
  `x/crypto`, `x/sys` and `x/text` updates they require. govulncheck v1.10.0
  under Go 1.27.4 reports no reachable vulnerability.
- `golang.org/x/net` v0.60.0 → v0.63.0, `golang.org/x/image` v0.43.0 →
  v0.48.0 and `golang.org/x/crypto` v0.57.0 → v0.60.0, with `x/sys` v0.50.0
  and `x/text` v0.44.0. This clears four advisories the code never called
  (`GO-2026-6866`, `GO-2026-6860`, `GO-2026-6222`, `GO-2026-5932`), so a
  verbose govulncheck scan is empty at every level.

### Fixed

- CI. Linux builds install `libwayland-dev` and `libxkbcommon-dev`, which the
  GLFW 3.4 that Fyne 2.8 uses needs for its Wayland backend; the build
  documentation lists them too. The Linux package script no longer rewrites
  `assets/Icon.png` at 512 px, so packaging on any platform leaves the tracked
  icons as `make icon` produces them, and the icons are regenerated to match.
  The Windows resource check inspects the packaged executable
  (`build/windows/package.sh --keep-stage`) instead of the resource-less one
  from a plain `go build`. staticcheck moves to 2026.2.2 and govulncheck to
  v1.10.0, because the old pins cannot analyse code under Go 1.27.

### Documentation

- The security reference lists every cryptographic component with its
  exposure to a quantum computer. The coverage plan is in
  `docs/plans/post-quantum.md`.

**Vault format:** unchanged.

## [0.3.0] - 2026-12-06

Android 0.2.0 (versionCode 2) was an interim APK built from part of these
changes and signed with the gomobile debug key; it was not released. 0.3.0
(versionCode 3) carries all of them and is the first APK signed with the
release key.

### Added

- Biometric unlock on Android 11 and newer (first in the interim 0.2.0
  build). Off by default; when turned on, the vault's derived key, never the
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
  script refuses any other. It adds the Java bridge as `classes2.dex`. The
  0.2.0 APK was then re-signed with the same gomobile debug certificate as
  0.1.0 so it installed over an existing copy; later builds use the release
  key described under Security.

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

### Security

- The Android APK is signed with the project's own release key. 0.1.0 and
  0.2.0 were signed with gomobile's debug key, whose private half is
  published in Fyne's source, so anyone could build an APK with the package
  name `com.syntrope.passwordmanager` that Android would accept as an update
  and that could read the vault after the next unlock. The new APK carries a
  v3 signing lineage from the gomobile key to the release key, so it installs
  over 0.1.0 and 0.2.0 and keeps the vault. Once it is installed, Android 9
  and newer refuse any APK signed with the gomobile key alone, including one
  that tries to roll the key back. Android 5.0 to 8.1 do not support
  rotation and keep trusting the gomobile key. See ADR-0019.
- The Android APK is no longer debuggable, so `adb run-as` cannot read the
  app's files, and the packaging script refuses a debuggable build. The file
  is now named `PasswordManager-<version>-android-arm64.apk`, without
  `-debug`.
- The acoustic duress alert uses a new record format, PMA2. Each record is
  sealed with HPKE in PSK mode (RFC 9180) to the listener's X25519 key and a
  256-bit pairing secret, instead of PMA1's NaCl anonymous box to the key
  alone. A recording of an alert now stays unreadable to someone who later
  breaks X25519, for example with a quantum computer, unless they also have
  the pairing secret; RFC 9180 calls this protection plausible but not
  proven. Only a holder of the pairing code can now make an alert the
  listener accepts. The record is still 97 bytes and the sound is unchanged
  in length. The pairing code (public key and secret, 64 bytes as Base64URL)
  is a secret: it is entered in a masked field and stored in the app's
  preferences file, which is not encrypted. A PMA1 pairing is removed on
  update and must be redone. See ADR-0020.
- New master and duress passwords are checked against the zxcvbn guessing
  estimator. One it rates 0 or 1 (common passwords, English words, names,
  keyboard runs, l33t spellings, dates, and their combinations, under about
  2×10⁸ estimated guesses) is refused; 2 or 3 is accepted with a warning. A
  line under the field shows the verdict while you type. The check knows
  English only: Ukrainian words and the Ukrainian keyboard layout are not
  recognised. Existing vaults are not re-checked.
- In the duress vault, Security & Backup no longer shows or changes the
  primary vault's biometric unlock. The card appeared there, said whether the
  primary vault had biometric unlock on, and could turn it on or off; the decoy
  session also used up the offer to re-enable it after the phone's biometrics
  changed.

### Vault format

- Unchanged. PMV1 already uses only symmetric primitives (Argon2id and
  XChaCha20-Poly1305 with 256-bit keys), which a quantum computer weakens to
  about 128-bit security at most.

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

[Unreleased]: https://github.com/kaydanko/password-manager/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/kaydanko/password-manager/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kaydanko/password-manager/releases/tag/v0.3.0
