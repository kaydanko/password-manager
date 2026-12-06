# Security reference

[Security policy](../SECURITY.md) |
[Threat model](THREAT_MODEL.md) |
[PMV1 format](VAULT_FORMAT.md) |
[Acoustic alert protocol](ACOUSTIC_ALERT_PROTOCOL.md)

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
- Acoustic PMA1 records contain no vault name, key, password, or credential
  data and are independently anonymous-box encrypted to a paired listener.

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

The creation and password-change forms require at least 12 characters. That UI
policy does not estimate entropy and is not encoded into PMV1.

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

The supported Android artifact is an arm64, debug-signed APK with
`android:debuggable="true"`. Its custom manifest declares exactly one
permission, `USE_BIOMETRIC`, and none for INTERNET, external storage,
RECORD_AUDIO, or camera access; the packaging script refuses an APK that holds
any other permission. It sets
both `allowBackup` and `fullBackupContent` to false. The pinned packager cannot
compile the newer `dataExtractionRules` resource, so this is a verified debug
policy, not a complete Play-release backup policy.

Fyne maps `Storage().RootURI()` to Android `getFilesDir()/fyne`. Vault
ciphertext, the encrypted backup, and non-secret preferences therefore stay in
the application sandbox without external-storage permission. Debuggable
packages remain inspectable by a development host through `adb shell run-as`;
do not use the debug APK as a production distribution.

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

Because the APK is debuggable, a host with an authorised `adb` connection can
read the sealed blob with `run-as`. That blob is useless without the Keystore
key, which cannot be exported and does not work without the biometric check;
the same host could, however, attach a debugger to the running app after the
vault is unlocked, with or without biometrics.

Screen-capture exclusion is unavailable. The application uses
`screenguard.Unsupported` and has no `FLAG_SECURE` integration. It must remain
labelled unavailable until a platform adapter enforces it.

No Android App Bundle or release signature is produced. Play distribution
requires `bundletool`, user-owned release signing material and keystore
handling, a release manifest/backup review, `FLAG_SECURE`, and
physical-device audio QA. A release key would also change the signing
certificate, so installing a release build over this debug build would need
an uninstall first, which deletes the vault.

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
exactly three non-secret values: the enabled flag, a Base64URL 32-byte listener
public key, and a Base64URL random 16-byte device ID. Re-pairing creates a new
device ID. The password manager stores no listener private key, symmetric
alert secret, vault key, master password, or alert plaintext.

PMA1 version 1 fixes a 42-byte plaintext, a 90-byte NaCl anonymous box, and a
97-byte wire record. Each explicit duress-vault lock or close while the duress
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

NaCl anonymous boxes give the receiver confidentiality and ciphertext
integrity but do not authenticate the sending device. Anyone with the public
key can forge an alert, and captured records can be replayed. A receiver must
apply a timestamp acceptance window and deduplicate `(device ID, event ID,
kind)`.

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

## Toolchain and dependency hygiene

The module requires Go 1.26.5 or newer, allowing automatic toolchain selection
to use the verified Go 1.26.5 floor. CI uses the latest patched stable Go
release. Local verification with Go 1.26.3 found reachable standard-library
advisories fixed in 1.26.4 and 1.26.5.

`golang.org/x/image` is kept at v0.43.0 or newer to address reachable TIFF
decoder advisories. CI pins `govulncheck` v1.6.0 and staticcheck 2026.1
(`honnef.co/go/tools` v0.7.0). No reachable symbol advisory is acceptable at
release; a standard-library finding must be fixed by the Go toolchain, not
hidden with a module change.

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
