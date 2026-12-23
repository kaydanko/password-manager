# Security reference

[Security policy](../SECURITY.md) |
[Threat model](THREAT_MODEL.md) |
[PMV1 format](VAULT_FORMAT.md) |
[Acoustic alert protocol](ACOUSTIC_ALERT_PROTOCOL.md) |
[Quantum and AI guessing](#quantum-computers-and-ai-assisted-guessing)

This page is the operational and numeric security reference for Password manager
v0.1. The [threat model](THREAT_MODEL.md) explains what the properties do and
do not defend.

## Security properties

- Complete vault JSON is encrypted and authenticated with
  XChaCha20-Poly1305.
- Argon2id v1.3 derives a 256-bit key from the master password and a random
  salt.
- The fixed header, KDF parameters, salt, and nonce are authenticated as AEAD
  additional data.
- Generated passwords come from the system cryptographic generator. A
  512-bit pool mixes in timing jitter, system statistics, sensor readings,
  and user-interaction timing with HMAC-SHA-512, as a hedge against a
  faulty system generator. Character selection uses rejection sampling, so
  no character is more likely than another.
- PMV1 readers require exact file length, known IDs, zero flags, bounded KDF
  parameters, a 192-bit nonce, and a ciphertext with at least a 16-byte tag.
- The maximum plaintext is 64 MiB. File reads are bounded by the maximum valid
  PMV1 container size before allocation.
- Wrong passwords and authentication failures from structurally valid
  tampering return the same authentication sentinel.
- New vaults are persisted before they become unlocked. Credential changes in
  the UI are saved immediately or rolled back when the primary was not
  published.
- Every save uses a fresh nonce and stores the previous valid ciphertext as
  `vault.pmv.backup`.
- Exact-ciphertext SHA-256 revisions are concurrency tokens, not password
  verifiers.
- Acoustic PMA2 records contain no vault name, key, password, or credential
  data and are each sealed with HPKE in PSK mode to a paired listener's key
  and pairing secret.
- The vault path uses symmetric cryptography only, so Shor's algorithm has
  nothing to break there; release manifests are signed with Ed25519 and
  ML-DSA-65 ([quantum computers](#quantum-computers-and-ai-assisted-guessing)).
- New master and duress passwords must be at least 12 characters and must not
  be among the guesses that dictionary and pattern tools try first.

## Argon2id profile and accepted limits

| Parameter | New-vault default | Accepted PMV1 range |
| --- | ---: | ---: |
| Memory | 65,536 KiB (64 MiB) | 19,456 to 262,144 KiB |
| Iterations | 3 | 2 to 6 |
| Parallelism | 4 lanes | 1 to 16 |
| Salt length | 16 bytes | 16 to 64 bytes |
| Derived-key length | 32 bytes | PMV1 requires exactly 32 bytes |

The general Argon2 validator accepts key lengths from 16 through 64 bytes, but
PMV1 rejects any value other than the 32 bytes required by
XChaCha20-Poly1305. Memory multiplied by iterations may not exceed 786,432
KiB-iterations. These ceilings bound attacker-controlled work; they are not an
automatic recommendation to use the maximum.

The creation, reset, password-change, and duress-setup forms require at least
12 characters and refuse a password that the zxcvbn estimator rates 0 or 1;
see [the guessing policy](#master-password-guessing-policy). The policy lives
in the interface and is not encoded into PMV1, so existing vaults keep opening
with their current password.

## Clipboard and auto-lock

Clipboard clearing defaults to 30 seconds. Supported choices are 15, 30, 60,
and 120 seconds. Expiry clears the clipboard only if a SHA-256 comparison shows
that it still contains the secret Password manager wrote. Explicit lock and
background transitions clear it immediately.

Auto-lock defaults to five minutes. Supported choices are disabled, 1, 5, 15,
30, and 60 minutes. Backgrounding locks regardless of the inactivity setting.
Locking invalidates in-flight UI jobs, dismisses overlays, clears owned secret
widgets, discards the unlocked application state, and clears the derived-key
session.

Auto-lock and clipboard preferences are stored by Fyne outside the encrypted
vault. They do not contain credentials.

On Android, Home/app switch is an immediate security lock rather than the
desktop focus-grace path. It invalidates work and clears presented secrets and
the clipboard before a returning Activity can show authentication again.

## Android build and platform boundary

The supported Android artifact is an arm64 APK signed with the project's
release key and built with `android:debuggable="false"`. Its custom manifest
declares exactly one
permission, `USE_BIOMETRIC`, and none for INTERNET, external storage,
RECORD_AUDIO, or camera access; the packaging script refuses an APK that holds
any other permission, and refuses a debuggable one. It sets
both `allowBackup` and `fullBackupContent` to false. The pinned packager cannot
compile the newer `dataExtractionRules` resource, so this is a verified
policy for this APK, not a complete Play-release backup policy.

Fyne maps `Storage().RootURI()` to Android `getFilesDir()/fyne`. Vault
ciphertext, the encrypted backup, and non-secret preferences therefore stay in
the application sandbox without external-storage permission. Because the APK
is not debuggable, `adb shell run-as` cannot reach that sandbox and a debugger
cannot attach to the app.

### Android signing key

Android 0.1.0 and 0.2.0 were signed with gomobile's debug key, which Fyne uses
by default and whose private key is printed in Fyne's source (certificate
SHA-256 `7406e14b…6973846`). Anyone can sign with it, and Android installs an
APK over the app when the certificate is accepted. Such an impostor would run
as the app: it could read the vault file, ask the Keystore to unseal the
biometric key, and show a fake unlock screen.

Later builds are signed with a release key that only the maintainer holds
(RSA-4096, certificate SHA-256 `091bba0c…bdb965cc`), with an APK Signature
Scheme v3 proof of rotation from the gomobile certificate
([ADR-0019](adr/0019-android-release-key-rotation.md)):

- 0.1.0 and 0.2.0 update in place and keep the vault and biometric unlock.
- On Android 9 (API 28) and later, once a rotated build is installed, Android
  refuses an APK signed by the gomobile key alone. The gomobile signer in the
  lineage has no rollback capability.
- Android 5.0 to 8.1 cannot verify rotation. They check the v1 and v2
  signatures, which still come from the gomobile key, so on those versions a
  gomobile-signed APK can still replace the app. Install only from the store
  page and compare the published SHA-256.
- On Android 9 to 11, a platform bug may let another app's lineage change the
  capabilities of a signer it shares with this app, and every app signed with
  gomobile's default key shares the gomobile signer. This case has not been
  tested.
- A phone that has not installed a rotated build yet is still exposed.

`build/android/package.sh` pins both certificates and the committed lineage
(`build/android/signing-lineage.bin`) and checks the signed APK with
`apksigner`. The keystore lives outside the repository, mode 600, and its
password comes from the macOS Keychain over a pipe.

### Android biometric unlock

Biometric unlock on Android is optional, off by default, and works on Android
11 (API 30) and newer. It follows the Touch ID and Windows Hello design:

- What is stored is the 32-byte key Argon2id derived for this vault, never the
  master password. The key is sealed with AES-256-GCM by a non-exportable
  Android Keystore key and the result (version byte, 12-byte IV, ciphertext and
  tag) is kept in the app's private `SharedPreferences` under an opaque alias
  derived from the vault ID.
- The Keystore key requires user authentication for every use
  (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`), so it can only
  seal or open after a `BiometricPrompt` check of class `BIOMETRIC_STRONG`
  bound to that very cipher operation. Device PIN or pattern cannot stand in
  for the biometric.
- The key is created with `setInvalidatedByBiometricEnrollment(true)`. When a
  fingerprint or face is added or all are removed, Android destroys it; the app
  then deletes the sealed blob, says on the unlock screen that biometric unlock
  was turned off, and after a successful master-password unlock offers to turn
  it back on with one fresh check.
- A sealed key that no longer opens the vault (the master password was changed
  elsewhere) is deleted and reported the same way as on the desktop.
- When the phone has no strong sensor, nothing enrolled, the sensor is
  unavailable, a security update is pending, or the system is older than
  Android 11, turning the switch on shows a modal with the reason. When the
  fix is to enrol a fingerprint or face, the modal opens
  `Settings.ACTION_BIOMETRIC_ENROLL` (falling back to the security settings).
  The modal also says that some phones can lock a single app with the phone's
  own lock and that Password manager cannot turn that on itself.
- The settings screen reports where the Keystore key lives: secure hardware
  (TEE or StrongBox) or software, as Android reports it for that key.

The Go code reaches Android through a small Java class compiled into
`classes2.dex` and called over JNI on a JVM-attached thread; see
[ADR-0018](adr/0018-android-biometric-bridge.md). The bridge never receives
the master password, never logs, and zeroes its copies of the vault key after
use.

The 0.1.0 and 0.2.0 APKs were debuggable: a host with an authorised `adb`
connection could read the sealed blob with `run-as` (useless without the
Keystore key) and attach a debugger to the running app after the vault was
unlocked. Later APKs are not debuggable, which closes both.

Screen-capture exclusion is unavailable. The application uses
`screenguard.Unsupported` and has no `FLAG_SECURE` integration. It must remain
labelled unavailable until a platform adapter enforces it.

No Android App Bundle is produced. Play distribution requires `bundletool`, a
release manifest/backup review, `FLAG_SECURE`, and physical-device audio QA.

## Files and backups

The primary is `vault.pmv`; the automatic backup is
`vault.pmv.backup` in the same private application data directory. Both are
complete encrypted PMV1 containers.

When duress access is configured, `vault.pmv.local` is a second independent
PMV1 container with its own Argon2id salt, derived key, credentials, revision,
and `vault.pmv.local.backup`. It contains no reference to the primary password
or primary credentials. The neutral filename reduces accidental disclosure in
ordinary UI support flows but does not hide the file from filesystem analysis.

A normal save makes the backup the previous valid revision. A master-password
change instead publishes independently encrypted backup and primary
containers under the new password, so neither remains openable with the old
password after success.

`ErrPartialPublication` means the backup changed but the primary did not.
`ErrDurabilityUncertain` means the requested primary is already visible and
authoritative, but a later durability step failed. Preserve these distinct
meanings in UI and automation.

See [HOW_TO.md](HOW_TO.md#back-up-the-encrypted-vault) before copying or
restoring either file.

## Duress access boundary

The duress password is never stored. On setup it is used only to derive the
secondary PMV1 key; on unlock it follows the same bounded Argon2id and
XChaCha20-Poly1305 path as the primary password. When the secondary file exists,
both candidates are authenticated before selection so primary and duress
success take comparable KDF work. The unlocked UI does not label a decoy
session, and decoy edits persist through the normal encrypted save path.

This protects the presentation of real credentials during an on-screen coerced
unlock. It does not provide a hidden volume, resist a forensic inspection of
the application directory, or protect against the hostile-OS and same-user
process actors excluded by the threat model.

## Acoustic duress alert

Pairing is available only from the primary vault. Fyne preferences retain
three values: the enabled flag, the pairing code (Base64URL of the listener's
32-byte X25519 public key and a 32-byte pairing secret), and a Base64URL
random 16-byte device ID. The pairing code is a secret, and Fyne preferences
are an unencrypted file in the user's profile: whoever reads it can create
alerts the listener accepts. Re-pairing replaces the code and creates a new
device ID. The password manager stores no listener private key, vault key,
master password, or alert plaintext. A PMA1 pairing, which held only a public
key, is removed and must be redone.

PMA2 version 2 ([ADR-0020](adr/0020-pma2-hpke-psk-duress-alert.md)) fixes a
42-byte plaintext, a 90-byte HPKE PSK-mode sealed value (RFC 9180,
DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305), and a 97-byte
wire record. Each explicit duress-vault lock or close while the duress
vault is still unlocked prepares two independently randomized records in the
order `COMPROMISE`, `SOS`. They share a UTC Unix timestamp, random 16-byte
event ID, and the paired 16-byte device ID. Primary sessions, locked services,
failed or biometric unlocks, inactivity auto-lock, and focus-loss/background
handling do not emit records. Android background handling may retain already-
encrypted records until the Activity either returns or stops; return wipes
them, while stopped may attempt them once.

The wire records use CRC-16/X-25, LSB-first octets, bit stuffing after five
consecutive one bits, and `0x7e` frame flags. Raw output is 48,000 Hz mono
signed-int16LE at 1,200 baud, with bit 1 at 1,300 Hz, bit 0 at 2,100 Hz, 16
preamble flags, and a 20 ms silent guard between the two frames. CRC is only a
channel-error check. Exact byte, bit, and receiver-validation requirements are
in [ACOUSTIC_ALERT_PROTOCOL.md](ACOUSTIC_ALERT_PROTOCOL.md).

Opening a record needs both the listener's private key and the pairing
secret, so a recording stays confidential if only the public-key part is later
broken (see [quantum computers](#quantum-computers-and-ai-assisted-guessing)).
A successful open shows the sender held the pairing secret, not which paired
device sent it. Anyone with the pairing code can forge an alert, and captured
records can be replayed. A receiver must apply a timestamp acceptance window
and deduplicate `(device ID, event ID, kind)`.

Playback begins only after vault/UI/clipboard cleanup and is synchronous with
a three-second deadline, but remains audible and best effort. Mute, headphones
or Bluetooth routing, distance, noise, microphone filtering, receiver
permission/sleep, force-kill, crash, power loss, and OS shutdown can prevent
delivery. No receiver is implemented here, no cross-device hardware QA result
is claimed, and arbitrary nearby devices do not automatically receive or
understand the sound.

On Android, explicit in-app **Lock** is the reliable initiation path while the
process is alive. Home/app switch emits nothing; a later stopped callback is
best effort, and force-stop/process kill may deliver no callback. Oto's Android
Oboe backend is present in the build, but no real-device
speaker-to-microphone FSK qualification has been completed.

## Quantum computers and AI-assisted guessing

A large quantum computer breaks RSA and elliptic-curve cryptography with
Shor's algorithm. Against symmetric keys and hash functions it only has
Grover's algorithm, which leaves a 256-bit key about 128-bit security. Every
use of cryptography in the project, sorted by that difference:

| Component | Algorithms | Against a quantum computer |
| --- | --- | --- |
| Vault key from the master password | Argon2id v1.3, 256-bit output | Symmetric; each guess is still a full Argon2id run |
| Vault, decoy vault and `.backup` files | XChaCha20-Poly1305, 256-bit key | Symmetric, about 128-bit |
| Biometric vault key | macOS Keychain, Windows DPAPI, Android Keystore AES-256-GCM | Symmetric at rest |
| Acoustic duress alert (PMA2) | HPKE `mode_psk`: X25519 plus a 256-bit pairing secret | X25519 breaks; a recording stays closed while the pairing secret is secret |
| Desktop release manifest (`SHA256SUMS`) | Ed25519 and ML-DSA-65 (FIPS 204), both required | Post-quantum through ML-DSA-65 |
| Android APK | RSA-4096 with a v3 rotation lineage | Classical only, not covered |

The app makes no network connections and has no sync or sharing, so no
traffic exists to record for later decryption. `tests/architecture_test.go`
fails the build when code imports RSA, elliptic-curve or HPKE packages
anywhere not on its reviewed list, and that list matches this table. New
features that need public keys must use a hybrid ML-KEM-768 + X25519 KEM or
Ed25519 + ML-DSA-65 signatures ([AI rules](AI_RULES.md), rule 11). The
coverage plan is in [plans/post-quantum.md](plans/post-quantum.md).

### The vault

The vault uses only symmetric cryptography: Argon2id turns the master password
into a 256-bit key, and XChaCha20-Poly1305 encrypts the vault with it. Shor's
algorithm, which breaks RSA and elliptic-curve keys, does not apply to either.
Grover's algorithm searches a key space in about the square root of the
classical number of steps, so a 256-bit key keeps about 128-bit security
against it. PMV1 did not change for this reason.

For the master password the square root applies at best to the number of
guesses, and each guess is still a full Argon2id run with 64 MiB of memory,
which the quantum computer would have to perform itself. A stolen vault file
is threatened the classical way: many machines running Argon2id over a list
of likely passwords, most likely first.

### Master-password guessing policy

Some guessing tools order that list with models trained on leaked
passwords. A model does not make Argon2id faster; it puts the passwords
people actually choose near the front of the list. The only defence is a
password that no such list puts near the front, and the forms now check for
the common cases.

The creation, reset, password-change, and duress-setup forms assess the new
password with zxcvbn (`github.com/ccojocar/zxcvbn-go` v1.0.4), a Go port of
Dropbox's estimator. It looks for common passwords, English words, names and
surnames, QWERTY, Dvorak and keypad runs, l33t spellings, dates, repeats, and
sequences, and estimates how many guesses the password would take:

| zxcvbn score | Estimated guesses | Outcome |
| --- | --- | --- |
| 0 or 1 | fewer than about 2×10⁸ | Refused, with an explanation under the field |
| 2 or 3 | up to about 2×10¹² | Accepted with a warning |
| 4 | more | Accepted |

The 12-character minimum still applies first. Only the first 32 characters are
assessed, because the estimator's work grows quickly with length and it runs
on every keystroke. The duress password meets the same floor, so every new
password that opens a vault meets one rule.

The estimate is a floor, not a guarantee. The dictionaries are English and
the keyboard graphs are Latin layouts: Ukrainian words and the Ukrainian
keyboard are not recognised, so `йцукенгшщзхї`, one row of that keyboard,
scores 4. Facts about the person (a birthday, a pet, a street) are invisible
to it too. Four or more unrelated random words, or a long generated password,
remain the advice. The estimator adds about 7 MiB of memory and about 25 ms
on a laptop at launch, when it loads its word lists.

### The acoustic alert

The alert is the only public-key cryptography in the app. PMA1 records were
sealed to the listener's X25519 key alone, so anyone who recorded the sound
could read it once X25519 is broken ("harvest now, decrypt later"). PMA2 seals
each record with HPKE in PSK mode, which mixes a 256-bit pairing secret into
the key schedule. RFC 9180 §9.1 states that secrecy then holds unless the
listener's private key and the pairing secret are both compromised; §9.1.3
notes that this protection against a quantum adversary is plausible but not
proven. The record size did not change. ML-KEM was not used: even an
ML-KEM-512 ciphertext is 768 bytes, about eight times the whole record, and
two such records would not play within the three-second bound
([ADR-0020](adr/0020-pma2-hpke-psk-duress-alert.md)).

### Release signatures

A checksum only proves that a download matches the published list; whoever
can change the release page can change both. From the first release signed
under [ADR-0021](adr/0021-hybrid-post-quantum-release-signatures.md),
`SHA256SUMS` carries two detached signatures, `SHA256SUMS.ed25519.sig` and
`SHA256SUMS.mldsa65.sig`, made with keys whose public halves are committed in
`build/releasesign/keys/`. A manifest is valid only if both verify, so a
forger needs to break Ed25519 and ML-DSA-65 at once. A quantum computer
breaks only the first. How to verify, with the project's tool or with OpenSSL
3.5 or newer, is in
[the how-to guide](HOW_TO.md#verify-a-release-download).

Public-key fingerprints (SHA-256 of the PKIX DER encoding):

| Key | Fingerprint |
| --- | --- |
| Ed25519 | `78952b8fdd27b00b725cb3ae2b796978e590fd16b6f93db399b6eeb24c92cedc` |
| ML-DSA-65 | `625fa8d3ad9b438d46bb5ff5c47c6936bbb92afa7409b92c7a160b3c20b337df` |

The app has no self-update, so the signatures protect people who verify a
download before installing it.

### Not covered

- The Android APK is signed with RSA-4096, and a large quantum computer could
  forge RSA signatures. Android 17 adds hybrid RSA or EC plus ML-DSA APK
  signing; the project will adopt it once `apksigner` documents signing with
  a self-managed key (phase 2 of the plan).
- Releases made before ADR-0021 have unsigned checksums only.
- Malware on the device, a hostile operating system, and shoulder surfing are
  outside the threat model with or without quantum computers.

## Toolchain and dependency hygiene

The module requires Go 1.26.5 or newer, allowing automatic toolchain selection
to use the verified Go 1.26.5 floor. CI uses the latest patched stable Go
release. Local verification with Go 1.26.3 found reachable standard-library
advisories fixed in 1.26.4 and 1.26.5.

`golang.org/x/image` is kept at v0.48.0 or newer, which addresses the TIFF
decoder advisories and the VP8L allocation advisory `GO-2026-6222`. CI pins `govulncheck` v1.10.0 and staticcheck 2026.2.2
(`honnef.co/go/tools` v0.8.2). Analyzers built against an older Go cannot read
newer toolchain export data or language versions: staticcheck 2026.1 and
govulncheck v1.6.0 fail under Go 1.27, so the pins move with the Go release
CI uses. No reachable symbol advisory is acceptable at release; a
standard-library finding must be fixed by the Go toolchain, not hidden with a
module change.

Two direct dependencies were added for ADR-0020 and the guessing policy:
`github.com/cloudflare/circl` (BSD-3-Clause, now v1.6.3), whose `hpke`
package seals alert records, and `github.com/ccojocar/zxcvbn-go` v1.0.4 (MIT).
circl up to at least v1.6.3 does not validate PSK inputs in `mode_psk` (its
`verifyPSKInputs` switch uses bitwise ORs of the mode constants), so
`internal/cryptography/hpke_psk.go` checks the PSK and `psk_id` itself and is
tested against the RFC 9180 A.2.2 vector.

The verification record on 2026-12-06 used govulncheck v1.10.0. With the
local Go 1.27.1 it reported eleven reachable standard-library advisories
(fixed by Go 1.27.2 to 1.27.4, among them `GO-2026-6604` in `os.Root` on
Windows) plus two module findings: `GO-2026-4550` in circl v1.6.1 (fixed in
v1.6.3) and four HTTP/2 advisories in `golang.org/x/net` v0.56.0 (fixed in
v0.60.0). After updating both modules, the scan under Go 1.27.4 reports no
reachable vulnerability for the app or `build/releasesign`.

On 2026-12-07 a verbose scan under Go 1.27.4 still listed four findings that
the code does not call. `GO-2026-6866` and `GO-2026-6860` are in
`golang.org/x/net/html` v0.60.0, which Fyne's SVG loader imports only for
`html/charset`; `GO-2026-6222` is in the `x/image` WebP decoder and
`GO-2026-5932` is in `x/crypto/openpgp`, neither of which the app imports.
Updating to `x/net` v0.63.0, `x/image` v0.48.0 and `x/crypto` v0.60.0 (with
`x/sys` v0.50.0 and `x/text` v0.44.0) removed all four, and the verbose scan
now reports no vulnerability at the symbol, package or module level.

The local verification record on 2026-07-26 used Go 1.26.3 and
`govulncheck` v1.6.0:

| Reachability | Advisory | Local result and remediation |
| --- | --- | --- |
| Reachable | `GO-2026-5856` in `crypto/tls` | Remains in Go 1.26.3; fixed in Go 1.26.5 |
| Reachable | `GO-2026-5039` in `net/textproto` | Remains in Go 1.26.3; fixed in Go 1.26.4 |
| Reachable | `GO-2026-5037` in `crypto/x509` | Remains in Go 1.26.3; fixed in Go 1.26.4 |
| Reachable | `GO-2026-4970` in `os.Root` | Remains in Go 1.26.3; fixed in Go 1.26.5 |
| Imported package, vulnerable symbol not called | `GO-2026-5038` in `mime` | Toolchain update to Go 1.26.4 removes the finding |
| Required module, affected package not imported or called | `GO-2026-5932` in `x/crypto/openpgp` | No fixed module version; Password manager uses `x/crypto` Argon2 and ChaCha packages, not `openpgp` |

The same scan initially found four reachable `x/image` TIFF advisories:
`GO-2026-5066`, `GO-2026-5062`, `GO-2026-5032`, and `GO-2026-4815`.
Updating `x/image` from v0.24.0 to v0.43.0 removed all four reachable
dependency findings. The remaining reachable findings above are caused by the
installed Go 1.26.3 standard library, so CI deliberately selects patched
`stable`. Repeating the scan with the downloaded Go 1.26.5 toolchain reported
zero affected symbol or imported-package vulnerabilities; only the uncalled
module-level `x/crypto/openpgp` advisory remained.

## Reporting and assurance

Follow the private-reporting guidance in the root [security policy](../SECURITY.md)
and never attach real secrets. Password manager has not received an independent
professional security audit. Library selection, tests, fuzzing, static
analysis, and this documentation reduce risk but are not substitutes for one.
