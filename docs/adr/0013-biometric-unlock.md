# ADR-0013: OS unlock stores the vault key, not the master password

## Status

Accepted

## Context

Typing a long master password every time the vault auto-locks is the main
reason users weaken it or disable locking. Touch ID and Windows Hello remove
that friction.

The tempting implementation is to put the master password in the keychain and
replay it after a biometric check. That is the wrong secret to store. The
master password is the user's most valuable credential, it is frequently reused
across services in practice, and it is the one value that can reconstruct every
future key for the vault. [ADR-0009](0009-key-only-unlocked-session.md) already
established that it is never retained in memory; persisting it to disk would be
strictly worse.

## Decision

Biometric/Hello unlock stores the **derived vault key** — the 32-byte Argon2id
output for the vault's current salt — never the master password. The platform
adapter selects the strongest supported local storage and reports its
enforcement tier to the UI.

macOS supporting decisions:

- **`kSecAccessControlBiometryCurrentSet`**, not `...BiometryAny`. The item is
  bound to the fingerprints enrolled at the time of storage, so an attacker who
  adds their own fingerprint invalidates the item rather than gaining access.
- **`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`**, so the key is excluded
  from iCloud keychain sync and from backups. It never leaves the Mac.
- **`touchIDAuthenticationAllowableReuseDuration = 0`**, so a recent unrelated
  Touch ID check cannot be reused. Opening a password vault is always a
  deliberate act.
- **Storage is opt-in per vault**, and the vault identity is the application
  ID, so a QA launch can never touch the production item.
- `storage.OpenSessionWithKey` performs no key derivation. A key that does not
  match the container's salt fails AEAD authentication exactly as a wrong
  password would.

## Consequences

A disclosure of the stored key compromises this one vault, not a password the
user may have reused elsewhere. Recovery is a master-password change rather
than an audit of every account.

Rotation is automatic and requires no bookkeeping. Changing the master password
generates a fresh salt, so every previously enrolled key stops authenticating.
The UI detects that case, removes the stale keychain item, and asks for the
master password — which is why `ErrBiometricKeyStale` exists as a distinct,
non-alarming error rather than surfacing as "authentication failed".

The master password remains required on first run, after disabling local
unlock, after a master-password change, and on any new device. Touch ID and
Windows Hello are convenience layers over an already-encrypted vault, never a
replacement for the password.

Unlocking with Touch ID is also markedly faster than the password path, because
it skips the deliberately expensive Argon2id derivation
([ADR-0005](0005-argon2id-key-derivation.md)). That is acceptable because the
key it retrieves is itself gated by a biometric check.

## macOS tiers and signing constraint

The data-protection keychain that backs `SecAccessControl` requires the binary
to be signed with a `keychain-access-groups` entitlement, which requires an
Apple Developer ID. An unsigned or ad-hoc signed build gets
`errSecMissingEntitlement` (-34018), and an ad-hoc signed binary that merely
*declares* the entitlement is killed outright by the system at launch. Both
were verified experimentally, not assumed.

Since [ADR-0012](0012-ad-hoc-signed-macos-installer.md) ships an ad-hoc signed
installer, a single-tier design would mean no Touch ID at all for the default
build. Instead there are two, and the active one is detected at runtime:

| Tier | Storage | Who enforces the biometric check |
| --- | --- | --- |
| `TierSecureEnclave` | Data-protection keychain, `kSecAccessControlBiometryCurrentSet` | The OS. The keychain will not release the key without biometry, even to this app. |
| `TierApplicationEnforced` | Ordinary login keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | This process, via `LAContext.evaluatePolicy`, before it reads the item. |

`detectTier` probes strongest-first by writing and immediately deleting a
throwaway item, so the answer reflects what the keychain will actually accept
rather than what the build *ought* to support.

The second tier is weaker and the settings screen says so in plain language.
The item is still protected by the login keychain's ACL — another process
asking for it triggers macOS's own access prompt — but the biometric check
lives in the application, so malware already running as this user could patch
the binary to skip it. That is a genuine downgrade from hardware enforcement.

It is nonetheless the right trade. The alternative was no biometric unlock in
the shipping build, which pushes users toward shorter master passwords or
disabled auto-lock. Signing with a Developer ID upgrades to tier 1
automatically, with no code change and no re-enrolment beyond the usual
master-password path.

What does **not** change between tiers: the master password is never stored,
only the per-vault derived key is; and a master-password change invalidates any
stored key because the salt changes. On macOS the key is also excluded from
iCloud keychain sync and backups.

## Windows Hello tier

Windows uses `Windows.Security.Credentials.UI.UserConsentVerifier` to request
Windows Hello and current-user DPAPI (`CryptProtectData` /
`CryptUnprotectData`) to encrypt the derived vault key. Only DPAPI ciphertext
is stored, under HKCU with a SHA-256-derived value name rather than a raw vault
identifier.

The unlock order is a security invariant:

1. confirm that an encrypted value is enrolled;
2. request Windows Hello and require the exact `Verified` result;
3. only then read and DPAPI-decrypt the stored value.

This implementation reports `TierApplicationEnforced`. DPAPI protects the
stored key at rest for the Windows user, but it is not cryptographically bound
to the `UserConsentVerifier` result. A malicious process already running as
the same Windows user could copy and decrypt the value without showing the
Hello prompt; that actor is already outside this product's threat model.

`UserConsentVerifier` is a Windows Hello user-verification API, not a
fingerprint-only API. Depending on system configuration, Windows may offer a
fingerprint, face, or PIN. The UI therefore says Windows Hello and does not
claim that the key is hardware-bound or that a fingerprint is mandatory.

## Alternatives considered

**Store the master password in the keychain.** Simplest, and it makes the
biometric prompt gate the user's most reusable secret. Rejected outright.

**Store a random "fast unlock" key that encrypts the vault key.** One more
indirection with the same properties, since both values would live in the same
keychain item class. It would matter if the wrapping key were held elsewhere,
which it is not.

**Use LocalAuthentication as a gate and keep the key in an ordinary file.**
Rejected, and worth distinguishing from the tier 2 that was adopted. A key in
a plain file has no access control at all: any process running as the user
reads it directly and the biometric prompt is decoration. Tier 2 puts the key
in the login keychain, where the OS enforces a per-application ACL and prompts
the user when a different application asks for it. The biometric check is the
weaker half of tier 2; the keychain ACL underneath it is what makes the
difference from a file.

**Secure Enclave key (`kSecAttrTokenIDSecureEnclave`) wrapping the vault key.**
Stronger, since the wrapping key would be non-extractable hardware-bound. It
carries the same entitlement requirement, so it does not solve the signing
constraint, and it adds a key-wrapping layer. Worth revisiting once a Developer
ID exists.

**Linux fingerprint support.** Not implemented in v0.1. The
`biometrics.KeyStore` interface is platform-neutral and `Unsupported` is
returned there, so adding it remains a new build-tagged implementation rather
than a change to any caller.
