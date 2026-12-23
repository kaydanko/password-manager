# Threat model

[Documentation index](../README.md#documentation) |
[Security reference](SECURITY.md) |
[Architecture](ARCHITECTURE.md) |
[Acoustic alert protocol](ACOUSTIC_ALERT_PROTOCOL.md)

This model describes Password manager v0.1 as implemented. It is not a claim of a
professional security assessment.

## Assets and goals

Primary assets are master passwords, derived keys, credential fields, vault
plaintext, copied secrets, OS-enrolled unlock keys, the external listener's
private key, the acoustic pairing secret, and the integrity and availability
of the encrypted vault. Non-secret but integrity-sensitive assets include KDF
parameters, format/version fields, revision tokens, lock state, acoustic
listener public key/device ID configuration, and publication status.

The design aims to:

- keep vault contents confidential and authenticated when only PMV1
  ciphertext is obtained;
- reject malformed, oversized, or unsupported containers before unsafe
  allocation or cryptographic work;
- prevent stale cooperating writers from silently overwriting newer
  ciphertext;
- make pre-publication, partial-publication, and post-publication durability
  outcomes distinguishable;
- keep acoustic alert contents confidential and mutation-detectable for an
  already-paired listener without exposing vault material;
- reduce, but not promise to eliminate, secret lifetime in UI, clipboard, and
  owned mutable memory.

## Actors and scenarios

| Actor or event | In scope? | Security response |
| --- | --- | --- |
| Offline reader who copies `vault.pmv` or its encrypted backup | Yes | Argon2id-derived key and authenticated encryption protect contents, subject to master-password strength |
| Attacker who edits or truncates a PMV1 file | Yes | Structural validation plus AEAD authentication; wrong password and valid-structure tampering share a generic authentication error |
| Malformed KDF fields intended to cause excess work or a panic | Yes | Per-field and combined-work bounds are checked before Argon2id |
| Crash, full disk, failed rename, or failed directory sync | Yes | Temporary-file sync, atomic publication, backup-first ordering, and explicit publication error classes |
| Two cooperating Password manager/FileStore processes | Yes | One root-scoped OS lock plus exact-ciphertext revision CAS |
| Accidental clipboard retention or a late clear timer | Partly | Configured expiry, token invalidation, and clear-only-if-unchanged behavior |
| Malicious process running as the same OS user | No | It may read process/clipboard state, replace files, inject input, or tamper with the lock namespace |
| Root, administrator, kernel, hypervisor, debugger, or hostile OS | No | These actors can inspect memory or bypass filesystem and UI controls |
| Accidental exposure via screenshot, screen recording, or screen sharing | Partly | The window is excluded from capture by the OS on supported macOS/Windows paths (`NSWindowSharingNone` / `WDA_EXCLUDEFROMCAPTURE`). Android has no `FLAG_SECURE` integration, Linux is unsupported, and a camera pointed at the display still sees the screen |
| Cancelled or failed Touch ID / Windows Hello / Android BiometricPrompt check | Yes | The OS-stored vault key is not returned; master-password unlock remains available |
| Fingerprint or face added to an Android phone by someone who learned its PIN | Yes, for biometric unlock | The Android Keystore key is created with `setInvalidatedByBiometricEnrollment(true)`, so a new enrollment destroys it; the app removes the sealed vault key and requires the master password before biometrics can be turned on again |
| Person coercing an on-screen vault unlock | Partly | An optional duress password opens a separately encrypted, believable decoy vault; the unlocked UI does not label it and user edits persist |
| Nearby observer who hears an acoustic alert | Partly | The sound is observable, but PMA2 fields are sealed with HPKE in PSK mode to an already-paired listener's key and pairing secret |
| Attacker with the listener public key only | Yes | Cannot forge an alert that opens, and cannot read a recording without the pairing secret |
| Attacker with the pairing code (listener's owner, anyone shown the code, or a reader of the sender's Fyne preferences) | Device authentication is out of scope | Can forge an alert the listener accepts; receiver UI and policy must present the source as a code holder, not a verified device |
| Attacker replaying captured audio or PMA2 ciphertext | Partly | The receiver must enforce a timestamp window and deduplicate `(device ID, event ID, kind)`; the sender cannot prevent recording or replay |
| Recording kept until a quantum computer can break X25519 ("harvest now, decrypt later") | Partly | Opening a PMA2 record also needs the 256-bit pairing secret (RFC 9180 §9.1); the quantum-resistance of this hybrid is plausible but not proven (§9.1.3). The vault is symmetric and keeps about 128-bit security against Grover's algorithm |
| Offline guesser who orders guesses with a model trained on leaked passwords | Partly | Argon2id cost per guess is unchanged; new master and duress passwords that zxcvbn rates 0 or 1 are refused. English dictionaries only: Ukrainian words and keyboard rows are not recognised |
| Mute, headphones, noise, sleeping receiver, Android force-stop, crash, or power loss | Delivery guarantee is out of scope | Playback is bounded best effort and must never delay vault cleanup or process exit indefinitely; Android may receive no stopped callback after a force-stop |
| Forensic observer who can inspect the application data directory | No plausible-deniability guarantee | The optional second PMV1 file and its metadata are detectable even though its contents remain encrypted |
| Keylogger, accessibility scraper, or malicious Fyne/plugin dependency | No | Secrets are necessarily visible to the local UI process while in use |
| Forgotten or weak master password | Recovery is out of scope | There is no recovery service; offline guessing resistance depends on password entropy and KDF cost. The unlock screen can only offer to erase the vault and start over, which needs local UI access and an explicit confirmation, and destroys the credentials rather than revealing them |

## Trust boundaries

1. **User to UI.** Master passwords and credentials enter Go/Fyne widgets as
   strings. Masking hides display characters but does not create a secure
   input path against the host OS.
2. **UI to application.** Controllers convert master-password strings to
   temporary byte slices and call the application interface. UI error text is
   mapped to stable messages instead of displaying wrapped low-level errors.
3. **Application to storage.** Plaintext JSON is sealed before crossing the
   `VaultStorage` boundary. `FileStore` handles ciphertext only.
4. **Process to filesystem.** `os.Root`, safe filenames, regular-file checks,
   private POSIX modes, a persistent lock, and handle-relative operations
   constrain cooperative access beneath one root.
5. **Process to clipboard and platform driver.** The OS clipboard and desktop
   or Android windowing/lifecycle system are outside Password manager's
   confidentiality boundary.
6. **Process to OS user verification and protected storage.** Touch ID,
   Windows Hello, macOS Keychain, and Windows DPAPI are trusted platform
   services. Application-enforced tiers depend on this process preserving the
   authenticate-before-read order. On Android 11+, BiometricPrompt and the
   Android Keystore (TEE or StrongBox where the phone has it) are trusted
   platform services; there the order is enforced by the Keystore itself,
   because the key that seals the vault key only works inside an
   authenticated `CryptoObject` operation.
7. **Process to speaker, microphone, and paired listener.** The OS audio stack,
   physical channel, receiver microphone permission/state, and receiver
   implementation are outside the sender's delivery guarantee. The listener
   private key stays on that external receiver.
8. **Dependencies and toolchain.** Go, Fyne, Oto, `x/crypto`, `x/sys`,
   `x/image`, circl (`hpke` for alert records), zxcvbn-go (password
   estimator), the compiler, and the operating system are trusted
   dependencies and must be kept patched.
9. **Release publisher to downloader.** The release page and its host are
   untrusted. A download is trusted only if `SHA256SUMS` carries valid
   Ed25519 and ML-DSA-65 signatures from the keys pinned in the repository
   ([ADR-0021](adr/0021-hybrid-post-quantum-release-signatures.md)). The
   private keys are outside the repository and CI; whoever holds them can
   sign a release. Android updates rely on the APK signature instead.

There is no application network boundary in v0.1 because the product has no
account or sync protocol. The opt-in acoustic output is a one-way external
boundary, not network sync or discovery of arbitrary nearby devices.

## Mitigations and residual risk

### Vault cryptography

PMV1 authenticates every byte before ciphertext as AEAD additional data. Salt
and nonce come from `crypto/rand`; each seal uses a fresh 192-bit nonce.
Sessions reuse a salt/key only while a vault is unlocked, so ordinary saves
change the nonce but not the KDF salt. Password changes create a new salt and
key.

New master and duress passwords must be at least 12 characters and must not
be rated 0 or 1 by the zxcvbn estimator
([guessing policy](SECURITY.md#master-password-guessing-policy)). The vault
uses only symmetric primitives, so a quantum computer gains at most Grover's
square-root speedup: about 128-bit security for the 256-bit key, and no
shortcut around Argon2id's cost per password guess.

Residual risk: a weak master password remains guessable offline. The
estimator knows English words and Latin keyboard layouts only, so a password
built from Ukrainian words, the Ukrainian keyboard, or personal facts can pass
it and still be weak. Vaults created before the check keep their password
until it is changed. The implementation has not received a professional
cryptographic audit.

### Generated passwords

Each generated password is expanded from a seed that combines 64 fresh
bytes of `crypto/rand` with a 512-bit in-memory pool
([ADR-0023](adr/0023-entropy-pool-over-system-csprng.md)). The pool absorbs
timing jitter, runtime and kernel statistics, sensor readings where a
device has them, and the timing and position of user interaction. All
mixing uses HMAC-SHA-512, so a source that is constant or controlled by an
attacker cannot make a password more predictable than `crypto/rand` alone
would. The pool is re-keyed after every password.

Residual risk: the supplementary sources are unmeasured and several are
observable by other processes of the same user, so they are a hedge
against a faulty system generator and not a second guarantee. An attacker
who can read process memory sees the pool state and the password itself.

### Filesystem and concurrency

The vault root is narrowed to mode `0700` and temporary/lock files to `0600`
where POSIX modes apply. Writes use exclusive temporary creation, full write,
file sync, close, atomic publication, and a supported-Unix directory sync.
The lock filename is intentionally never removed because removing it can split
cooperating processes across different lock-file inodes.

Residual risk: another same-UID process or root can unlink or replace
`.pm-root.lock` after its identity check. Cooperating processes could then
lock different inodes. This active namespace attack is outside the model.

On Windows, mode bits do not establish a private DACL. The application does
not rewrite ACLs because replacing inherited administrator or recovery ACEs
without a verified policy can make access less safe. The supported deployment
is a user-private directory with an appropriate inherited DACL.

Windows handle-relative rename gives atomic visibility, but the current Go
path used here does not expose a directory flush guarantee. The Windows
`syncRootDirectory` implementation is therefore a no-op. Atomic visibility is
not the same as crash durability.

### Process memory and Go strings

Owned derived-key byte slices, plaintext byte buffers, and session salts are
overwritten before release where practical. Locking also clears application
references and presented UI values.

Residual risk: Go strings are immutable and may be copied by widget, JSON, and
runtime operations. Credential fields and UI master-password values use
strings, so physical erasure of every copy cannot be promised. Garbage
collection, swapping, crash dumps, and privileged memory inspection are not
controlled by the application.

### Clipboard and inactivity

Copied secrets default to a 30-second timeout and clear only if the clipboard
still contains the value Password manager wrote. Replacing the clipboard prevents a
late timer from erasing the replacement. Inactivity locking defaults to five
minutes, can be disabled, and is reset by meaningful in-app activity. Moving
the app to the background locks immediately, clears UI-held secrets, and
clears the clipboard.

Residual risk: other processes can read a secret before expiry. Clipboard
history and synchronization services may retain their own copies.

On Android, leaving the foreground locks immediately rather than using the
desktop focus-grace policy. Vault files and preferences use the app-private
`getFilesDir()/fyne` root, the manifest requests only `USE_BIOMETRIC` (no
network, storage, microphone, or camera permission), and supported backup
flags are disabled. The APK is not debuggable, so `run-as` and a debugger
cannot reach the app (0.1.0 and 0.2.0 were debuggable). It is not a Play
release.

### Impostor updates on Android

Android installs an APK over the app when the package name matches and the
signing certificate is accepted, and the replacement inherits the app's
sandbox. It can read the vault file, ask the Keystore to unseal the biometric
key, and show a fake unlock screen. 0.1.0 and 0.2.0 were signed with
gomobile's debug key, whose private half is public in Fyne's source, so anyone
could produce such an update.

Later builds are signed with a release key held only by the maintainer and
carry an APK Signature Scheme v3 proof of rotation from the gomobile
certificate, in which the gomobile signer has no rollback capability
([ADR-0019](adr/0019-android-release-key-rotation.md)). Existing installs
update in place.

Residual risk:

- Android 5.0 to 8.1 verify only the v1 and v2 signatures, which still come
  from the gomobile key, so an impostor signed with that key still installs
  there.
- On Android 9 and later the protection starts when a rotated build is
  installed; until then the phone accepts the gomobile key.
- On Android 9 to 11, a platform bug may let another app's lineage change the
  capabilities of a signer it shares with this app, and every gomobile-signed
  app shares the gomobile signer. This has not been tested.
- Whoever obtains the release key, or the Mac and its Keychain, can sign
  updates. Losing the key prevents further in-place updates.

### Touch ID and Windows Hello

Enabling local unlock stores only the current 32-byte derived vault key, never
the master password. A master-password change creates a new salt/key, so the
old OS entry becomes unusable and is removed after the failed stale-key unlock.

The strongest macOS tier binds release to the current biometric set in the
data-protection keychain. Unsigned macOS builds use an application-enforced
login-keychain tier. Windows uses an application-enforced tier: Windows Hello
must return `Verified` before the app reads and current-user DPAPI-decrypts the
stored key. Windows Hello may satisfy the prompt with a fingerprint, face, or
PIN according to OS policy.

Residual risk: application-enforced checks can be bypassed by malware already
running as the same OS user. In particular, Windows DPAPI protects the value at
rest but is not cryptographically bound to the Hello prompt. Same-user malware
is explicitly outside this model. Neither platform path is master-password
recovery; deleting the OS entry or moving to another device requires the
master password again.

### Android biometric unlock

On Android 11 (API 30) and newer, enabling biometric unlock stores only the
32-byte derived vault key, never the master password. A JNI bridge
(`classes2.dex`, see [ADR-0018](adr/0018-android-biometric-bridge.md)) creates a
per-vault AES-256-GCM key in the Android Keystore with
`setUserAuthenticationRequired(true)`,
`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` and
`setInvalidatedByBiometricEnrollment(true)`, seals the vault key with it inside
a `BiometricPrompt` `CryptoObject` operation, and keeps only the sealed blob in
private `SharedPreferences`. Unsealing needs a new `BIOMETRIC_STRONG` check per
unlock; the device PIN, pattern or password cannot release the key, and a
class 2 (weak) face unlock is not accepted.

This is a platform-enforced tier, stronger than the Windows DPAPI path:
unlike there, code running in this app cannot open the blob without a fresh
biometric check, because the Keystore refuses the cipher operation. The app
shows whether the phone keeps the key in secure hardware or in software.

When enrolled biometrics change, Android permanently invalidates the key. The
app detects that before showing the unlock screen, deletes the sealed blob,
explains why biometric unlock was turned off, and offers to turn it back on only
after a successful master-password unlock. A sealed key that no longer opens
the vault (master password changed) is deleted as on the desktop.

Residual risk:

- Anyone whose fingerprint or face is already enrolled on the phone can unlock
  the vault once biometric unlock is on. That is the convenience the person
  chose; the in-app text says so.
- An impostor update runs as the app and can ask for the biometric check
  itself; see [Impostor updates on Android](#impostor-updates-on-android) for
  where the signing key still allows one. 0.1.0 and 0.2.0 were also
  debuggable, so a host with an authorised `adb` connection could copy the
  sealed blob (useless without the Keystore key) and attach a debugger to an
  unlocked process; later APKs are not debuggable.
- A rooted or compromised OS, or a Keystore implementation that ignores its
  authentication flags, is outside this model.
- Phones on Android 8–10 are told that biometric unlock needs Android 11; they
  keep the master password. Vendor "app lock" features (Samsung, Xiaomi and
  others) can add a phone-level lock in front of the app; the app mentions
  them but cannot enable them.

Android still uses an explicit unsupported adapter for screen capture and has
no `FLAG_SECURE` bridge. Residual risk: screenshots and recordings are not
blocked on Android.

## Duress unlock

The optional duress password derives the key for a second PMV1 container. Setup
generates synthetic service credentials without reading or transforming any
primary credential. Once opened, the secondary vault uses the same application
validation, CRUD, atomic save, revision CAS, and encrypted backup behavior as
the primary vault, so user edits remain convincing across sessions.

When the secondary container exists, password unlock authenticates both
containers before selecting the primary on primary success or the secondary on
secondary-only success. Both failures produce the same authentication message.
Password-collision checks keep one password from opening both containers, and
biometric key enrollment is refused from a secondary session.

Residual risk: a second filename, file size, modification time, backup, and the
additional Argon2 work reveal the feature to a sufficiently capable observer.
The design improves an on-screen coerced-unlock outcome; it is not a hidden
volume, deniable encryption scheme, or defense against a hostile OS, debugger,
same-user malware, or filesystem forensics.

## Acoustic duress alert

Pairing is primary-vault-only and stores the pairing code (the listener's
public key and a 256-bit pairing secret), a random device ID, and an enabled
flag. The listener creates and retains the private key and creates the
pairing secret. The pairing code is a secret kept in Fyne's unencrypted
preferences file, so a same-user process that reads it can forge alerts. While the duress vault is actively unlocked, an explicit
**Lock vault** prepares two independent encrypted records with a shared event
ID. An eligible application-close path either prepares the same pair from the
active session or, on Android, consumes the opaque pair cached immediately
before its background lock. Playback attempts `COMPROMISE` then `SOS` only
after local secret cleanup. Inactivity auto-lock and ordinary focus/background
transitions play nothing, so Alt-Tab or Android Home/app switch cannot expose
the feature. Android foreground return wipes the pending pair; a later stopped
callback may consume it once.

HPKE in PSK mode (RFC 9180,
[ADR-0020](adr/0020-pma2-hpke-psk-duress-alert.md)) gives the listener
confidentiality and ciphertext integrity, and shows that the sender held the
pairing secret. It does not show which paired device sent a record: anyone
with the pairing code can forge a plausible event. Reading a record needs
both the listener's private key and the pairing secret, so a recording
survives a later break of X25519 alone. A captured valid record remains replayable unless the
receiver rejects stale timestamps and durably deduplicates `(device ID, event
ID, kind)`. CRC-16/X-25 detects noisy-channel corruption only and adds no
security property.

Residual risk: the alert is audible and can itself disclose the attempt to a
coercer. Mute or low volume, headphones or Bluetooth routing, distance, noise,
microphone filtering, missing permission, listener sleep, force-kill, crash,
power loss, and OS shutdown deadlines can all prevent reception. A compatible
receiver must already be installed, running, listening, and paired. This
repository contains no receiver and has not established a speaker-to-microphone
hardware delivery guarantee. The feature does not detect a compromised device
and does not notify ordinary nearby phones.

On Android, explicit in-app **Lock** is the reliable initiation path while the
process remains alive. Activity stopped delivery is best effort and force-stop
may bypass all callbacks. Oto/Oboe support in the APK does not establish a
physical speaker-to-microphone FSK result.

## Explicitly not implemented

There is no cloud or peer sync, browser extension, secure import/export,
general multi-vault selection, remote wipe, Android biometric unlock below
Android 11, Android `FLAG_SECURE`, Play AAB pipeline,
cross-platform hardware-backed key-storage guarantee, acoustic receiver
application, or master-password recovery in v0.4.
Adding any of these changes trust boundaries and requires a new threat-model
review.
