# Architecture

[Documentation index](../README.md#documentation) |
[Threat model](THREAT_MODEL.md) |
[PMV1 format](VAULT_FORMAT.md) |
[Acoustic alert protocol](ACOUSTIC_ALERT_PROTOCOL.md)

Password manager is a single-process desktop and Android application with
explicit boundaries between presentation, application policy, persistence,
and cryptography. The main architectural rule is that UI code does not encrypt
or write vault files directly.

## Component map

| Layer | Main packages | Responsibility |
| --- | --- | --- |
| Entry and composition | `cmd/password-manager`, `cmd/password-manager/internal/bootstrap` | Resolve production or isolated-QA startup, construct dependencies, attach lifecycle hooks, and close resources |
| Desktop and mobile presentation | `internal/ui` | Fyne screens and dialogs, device-specific navigation composition, safe user-facing errors, secret-widget ownership, and immediate-save controller behavior |
| Application | `internal/application` | Vault lifecycle, validation, credential operations, JSON serialization, dirty-state rules, and password-change transactions |
| Domain | `internal/domain` | Portable vault, credential, settings, and lifecycle data types |
| Storage | `internal/storage` | PMV1 parsing/sealing session, safe filenames, revision CAS, root lock, backup, and atomic publication |
| Cryptography | `internal/cryptography` | Argon2id parameter validation, XChaCha20-Poly1305 vault primitives, and HPKE PSK-mode sealing for alert records (RFC 9180, via circl) using reviewed Go cryptography packages |
| Platform adapters | `internal/platform/acousticalert`, `internal/platform/autolock`, `internal/platform/biometrics`, `internal/platform/clipboard`, `internal/platform/screenguard`, `internal/platform/sysentropy` | Opaque-record FSK audio, tokenized inactivity, OS user verification and protected key storage, conditional clipboard clearing, capture exclusion, and optional per-platform telemetry for the entropy pool |
| Password generation | `internal/generator` | Password generation with validated options and unbiased rejection sampling, from `crypto/rand` directly or from a ChaCha20 stream keyed by a `SeedSource` |
| Entropy pool | `internal/entropy` | 512-bit HMAC-SHA-512 pool seeded and re-seeded from `crypto/rand`, with a background collector for supplementary sources ([ADR-0023](adr/0023-entropy-pool-over-system-csprng.md)) |
| Password strength | `internal/passwordstrength` | zxcvbn guess estimate and the refuse/warn/accept verdict for new master and duress passwords; imports no other internal package |

`internal` package visibility keeps these APIs inside the module. Tests use
interfaces at the application, controller, timer, clipboard, and bootstrap
boundaries rather than a second production implementation.

## Startup and composition

`main.main` calls `bootstrap.Run`. Before creating a Fyne app, bootstrap reads
the two QA environment variables as one configuration. Production uses the
application ID `com.syntrope.passwordmanager`; QA uses the separate
`.qa` ID and a caller-supplied absolute data directory.

Bootstrap then:

1. resolves Fyne's private storage root and opens a `storage.FileStore`;
2. constructs `application.VaultService`, `ui.Controller`, the password
   generator, biometric key store, clipboard adapter, auto-lock service, and
   lazily initialized acoustic-alert emitter;
3. constructs the Fyne shell and registers foreground, background, and stopped
   lifecycle callbacks;
4. starts the native event loop and closes the store exactly once after shell
   cleanup.

The composition root resolves a testable device mode from Fyne. Desktop keeps
its rail and split list/detail view. Android uses one content pane, bottom
navigation, explicit list-to-detail/back navigation, phone-width auth and
dialogs, and no desktop minimum-size floor. Both modes reuse the same
controller, application service, encrypted files, and platform interfaces.

The app decides between Create and Unlock by checking whether `vault.pmv`
exists. It does not attempt to infer first-run state by decrypting a file.

## Create and unlock flow

On create, the controller enforces matching master passwords of at least 12
characters that `internal/passwordstrength` does not refuse; the form shows
the same verdict under the field while the person types. The application
service creates a version-1 empty vault,
derives a key session, seals the JSON, and persists it before reporting the
vault as unlocked.

On unlock:

1. `FileStore.Load` returns exact ciphertext plus its SHA-256 revision.
2. `storage.OpenSession` validates the PMV1 structure and KDF bounds before
   deriving a key.
3. XChaCha20-Poly1305 authenticates the header, salt, nonce, and ciphertext.
4. The application decodes and validates the JSON version, IDs, required
   fields, and timestamp ordering.
5. Only then does the service publish the unlocked in-memory state.

The session retains a derived key, public KDF parameters, and salt. It never
retains the master-password byte slice.

## Duress unlock and decoy vault

Security & Backup can provision an optional second PMV1 container under a
duress password. The controller generates a coherent set of synthetic
credential inputs with the existing cryptographic password generator; the
application assigns random IDs and believable historical timestamps, validates
the complete candidate vault, seals it once, and publishes it atomically. The
primary unlocked state is not replaced during provisioning.

When the secondary container exists, password unlock authenticates both the
primary and secondary candidates before selecting one. Primary success takes
precedence; otherwise secondary success becomes the active `name`, vault,
revision, and key session. Unlock receives only success or the existing generic
authentication error. A narrow session-kind query is used solely by the
Security & Backup composer to omit the duress-setup card; the vault screen and
credential flows receive no decoy marker.

After secondary unlock, ordinary credential CRUD, search, health calculation,
backup publication, and immediate-save rollback operate unchanged against the
active secondary filename. Primary and duress passwords are prevented from
colliding both at provisioning and during later password changes. Biometric key
export is primary-only so a decoy session cannot replace the enrolled primary
key.

The second container deliberately reuses PMV1 and plaintext JSON v1; no duress
password, verifier, or fake data is stored in Fyne preferences or the primary
vault.

## Acoustic duress-alert boundary

The acoustic alert is configured only from the primary vault. Fyne preferences
store the pairing code (Base64URL of the listener's 32-byte public key and a
32-byte pairing secret), a random 16-byte device ID, and an enabled flag. The
pairing code is a secret in an unencrypted preferences file; they never store
the listener private key, the vault key, the master password, or credential
data. The settings card is absent from the duress session, although the
internal exit path can read the already-validated pairing and wipes its copy
after use.

While the duress vault is actively unlocked, the application service can
prepare exactly two fixed-length PMA2 records, `COMPROMISE` then `SOS`. Both
contain the same timestamp, event ID, and device ID, and each 42-byte plaintext
is independently sealed with HPKE in PSK mode to a 90-byte value
([ADR-0020](adr/0020-pma2-hpke-psk-duress-alert.md)). The application
returns only opaque 97-byte wire records to presentation; the acoustic platform
adapter knows nothing about vaults, sessions, keys, or record plaintext.

The explicit **Lock vault** path prepares records before the service clears its
duress-session bit, then locks and clears presented secrets and the clipboard
before synchronous playback. Shutdown uses the same ordering inside its
exactly-once boundary and completes playback, failure, or the three-second
deadline before storage closes. Cancelling a dirty-vault lock discards the
prepared records. Primary sessions, failed and biometric unlocks, inactivity
auto-lock, and focus-loss/background security paths do not emit.

On Android, leaving the foreground first prepares only the two opaque records
when a duress session is active, then immediately locks and wipes. Home/app
switch emits nothing. Returning to the Activity discards those pending records
and keeps the vault locked; a later stopped callback may consume them once.
This preserves a best-effort Activity-destroy path without treating an
ordinary background transition as an emergency. Android force-stop or process
kill can bypass stopped callbacks, so explicit in-app **Lock** is the only
reliable initiation path while the process is alive.

`internal/platform/acousticalert` validates the two opaque records, adds
CRC-16/X-25 and RFC-1662-style flags/bit stuffing, and produces 48 kHz mono
signed-int16LE FSK. Oto is initialized lazily so an unconfigured run does not
open an audio device. The complete framing and external listener obligations
are frozen in [ACOUSTIC_ALERT_PROTOCOL.md](ACOUSTIC_ALERT_PROTOCOL.md). No
receiver or speaker-to-microphone hardware qualification exists in this
repository. Android links Oto's Oboe backend, but that build fact is not a
physical-device delivery result.

## Touch ID, Windows Hello and Android biometric unlock

Local unlock is an optional adapter behind `biometrics.KeyStore`; no platform
code enters the application or storage layers. After a master-password unlock,
the controller exports a copy of the current 32-byte derived vault key and
enrolls that copy. The master password is never passed to a platform adapter.

On macOS, the strongest tier stores the key in a data-protection keychain item
that binds release to Touch ID. Unsigned builds fall back to an
application-enforced login-keychain tier.

On Windows, the adapter uses this fixed order:

1. confirm that a DPAPI-encrypted value exists under HKCU;
2. call WinRT `UserConsentVerifier` and require the exact Windows Hello
   `Verified` result;
3. only then read and current-user DPAPI-decrypt the stored value;
4. return a Go-owned key copy to the controller, which clears it after opening
   the vault.

The Windows adapter is `TierApplicationEnforced`: the Hello result gates the
app's decrypt call but is not cryptographically bound to DPAPI. Its native
WinRT operation is contained in one synchronous C call so COM apartment
objects never cross Go scheduler threads. Enrollment stores only DPAPI
ciphertext under a SHA-256-derived registry value name.

Android composes `biometrics.AndroidKeystore` through
`biometrics.NewAndroid`, which the bootstrap hands a runner over
`fyne/driver.RunNative`. The adapter calls a Java class shipped as
`classes2.dex` over JNI ([ADR-0018](adr/0018-android-biometric-bridge.md)):
the vault key is sealed by a per-vault Android Keystore AES-GCM key that only
works inside a `BIOMETRIC_STRONG` `BiometricPrompt` operation and is
invalidated when enrolled biometrics change. Only the sealed blob reaches
`SharedPreferences`; Fyne preferences never hold key material. Through small
optional interfaces the adapter also reports why biometrics are unavailable,
opens the enrollment settings, detects an invalidated key without prompting,
and reports per vault whether the key lives in secure hardware. The UI turns
those into a modal with the reason, an unlock-screen message, and a one-time
offer to re-enable after a master-password unlock. Android requires API 30;
older systems report `AvailabilityUnsupportedSystem`.

Android still composes `screenguard.Unsupported`; no `FLAG_SECURE` bridge
exists, so the UI states that screen-capture protection is unavailable instead
of claiming it.

## Credential mutation and persistence

Application mutations operate on cloned candidate state and enforce the
64 MiB plaintext limit before replacing live state. The application boundary
marks successful mutations dirty; it does not write automatically.

The presentation controller adds the immediate-save policy for both shells:

1. capture a clean snapshot;
2. apply the mutation;
3. seal with a fresh nonce and call `FileStore.Save`;
4. if publication failed before the primary changed, restore the clean
   snapshot;
5. if publication is durability-uncertain, keep the committed state and new
   revision while showing a warning.

Each save compares the exact current ciphertext revision while holding the
root OS lock. It first publishes the previous valid ciphertext as
`vault.pmv.backup`, then atomically replaces `vault.pmv`.

Changing the master password creates a new salt/key session and independently
seals backup and primary under it. The old session is cleared only after the
new primary is authoritative. A partial publication leaves the old primary
and old session authoritative; a durability-uncertain primary makes the new
session authoritative.

## Lifecycle and concurrency

`VaultService` serializes all mutable vault/session state with one mutex and
has no process-global mutable state. `FileStore` combines an in-process
read/write mutex with one persistent `.pm-root.lock` per vault root. Supported
Unix systems use `flock`; Windows uses `LockFileEx`. The revision comparison
provides optimistic concurrency between cooperating processes.

The default data directory is Fyne `Storage().RootURI()`. On Android, Fyne
maps that root to `getFilesDir()/fyne` inside the Activity's app-private
sandbox, so the existing `FileStore` needs no external-storage path or storage
permission. The custom Android manifest declares no permissions and disables
the backup flags supported by the pinned packager.

Create, unlock, and master-password-change jobs that can derive keys run in a
goroutine. Credential mutations use the controller's immediate-save path from
their UI action. A monotonically increasing generation token invalidates stale
asynchronous completions after a background, lock, or shutdown event. Shutdown
marks the shell inactive, invalidates work, clears visible secrets while the
driver exists, stops auto-lock, locks, waits for all asynchronous jobs, locks
again, then closes the clipboard adapter. If an enabled alert was prepared
from an active duress session, bounded synchronous playback follows cleanup and
finishes before the composition root closes storage. The post-driver path
avoids native widget and clipboard calls.

Desktop foreground callbacks retain the focus-aware grace policy. Android
foreground exit instead calls the immediate security-lock boundary; foreground
return restores only authentication. Android stopped cleanup is driver-
independent because Fyne may deliver it after the native driver is gone.

The auto-lock service and clipboard adapter also use generation tokens so late
timers cannot affect newer state. Clipboard expiry hashes the value originally
written and clears only when the current clipboard still matches it.

## Clean boundaries to preserve

- Presentation may call the application interface, never storage or
  cryptography directly.
- Application owns vault validity and transaction semantics, not Fyne widgets.
- Storage accepts structurally valid PMV1 ciphertext and safe single
  filenames, never arbitrary paths or plaintext domain objects.
- Cryptography wraps reviewed library primitives; callers do not construct
  nonces, KDFs, or AEADs themselves.
- Biometric adapters may receive only the derived vault key. They must
  authenticate before releasing it, report their actual enforcement tier, and
  never describe Windows Hello as fingerprint-only or hardware-bound.
- A platform without a real biometric or screen-guard adapter must use the
  explicit `Unsupported` implementation; preferences are not a keystore and a
  manifest claim is not a substitute for Android `FLAG_SECURE` integration.
  The Android biometric adapter may keep only Keystore-sealed ciphertext in
  `SharedPreferences`, never a usable key.
- Platform preferences for auto-lock, clipboard timeouts, and acoustic-alert
  pairing live in Fyne preferences. Acoustic pairing contains only a public
  key, device ID, and enabled flag; none are part of encrypted vault JSON.

Future contributors should read [AI_RULES.md](AI_RULES.md) before changing any
of these boundaries.
