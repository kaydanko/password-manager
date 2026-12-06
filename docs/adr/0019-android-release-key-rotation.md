# ADR-0019: Sign the Android APK with a release key rotated from the gomobile key

## Status

Accepted. Replaces the signing and `debuggable` parts of
[ADR-0017](0017-android-phone-shell-and-lifecycle.md) and the re-signing
paragraph of [ADR-0018](0018-android-biometric-bridge.md).

## Context

The pinned Fyne packager (v1.7.2) signs every APK with gomobile's debug key.
Its private key is printed in Fyne's source
(`cmd/fyne/internal/mobile/build_androidapp.go`), so anyone can sign with it.
Android 0.1.0 and 0.2.0 shipped with that key (certificate SHA-256
`7406e14b…6973846`); 0.2.0 re-signed with it on purpose so that it would
install over 0.1.0.

Android lets an APK replace an installed app when the package name matches
and the signing certificate is accepted. With a public key, anyone could
build `com.syntrope.passwordmanager`, offer it as an update, and Android
would install it over the real app with its data. The replacement runs as the
same Linux user, so it can read `vault.pmv`, ask the Keystore to unseal the
biometric vault key (one fingerprint touch away), and show a fake unlock
screen to collect the master password. Vault encryption and the biometric
design do not protect against code that runs as the app itself.

The manifest was also `debuggable`: anyone with an authorised `adb`
connection could run code inside the app with `run-as` and attach a debugger.

Constraints that shape the fix:

- Fyne hard-codes `--min-sdk-version 21` in its `aapt2 link`, so the APK
  supports Android 5.0 and later.
- Signing key rotation exists only in APK Signature Scheme v3, verified from
  Android 9 (API 28). Android 7.0 to 8.1 verify v2, older versions v1.
  `apksigner` signs v1 and v2 with the oldest signer of a lineage.
- `apksigner`'s default puts a rotated key only in a v3.1 block, read from
  Android 13 (API 33); Android 9 to 12 then keep seeing the original key.
- Installed copies of 0.1.0 and 0.2.0 exist, and the app has no export or
  import, so a change that forces an uninstall loses their vaults.

## Decision

Sign with our own release key and prove the rotation from the gomobile key
with an APK Signature Scheme v3 lineage.

- The release key is RSA-4096 in a PKCS#12 keystore at
  `~/.config/syntrope/keys/password-manager-android.p12` on the maintainer's
  Mac, mode 600, alias `password-manager`. Its random password lives in the
  macOS Keychain item `syntrope.password-manager.android-signing`; the
  maintainer keeps an offline backup of both. Only the maintainer signs,
  on that Mac; CI does not. The certificate is
  `CN=Password manager, O=syntrope`, SHA-256 `091bba0c…bdb965cc`, valid until
  2056.
- `build/android/signing-lineage.bin`, made once with `apksigner rotate`, is
  the proof of rotation from the gomobile certificate to the release one. It
  holds the two certificates and the gomobile key's signature over the new
  one, no private key, so it is committed and pinned by SHA-256 in
  `build/android/package.sh`. The gomobile signer keeps only the
  installed-data capability, which lets 0.1.0 and 0.2.0 update in place
  with their vault. It has no rollback, shared-UID, permission or
  authenticator capability.
- `package.sh` signs with both signers: the gomobile key for v1 and v2, the
  release key for v3 with `--rotation-min-sdk-version 28`. It refuses a
  debuggable APK and fails unless `apksigner verify` reports v1, v2 and v3,
  one signer, the release certificate as the v3.0 signer, no v3.1 block, the
  gomobile certificate as the v2 signer for API 27 and below, and the
  committed lineage inside the signed APK. A Go test parses the committed
  lineage, checks both certificates and the capability flags, and verifies
  the gomobile key's signature over the release certificate.
- The manifest sets `android:debuggable="false"`. The artifact is now
  `PasswordManager-<version>-android-arm64.apk`.

## Consequences

On Android 9 and later, once a rotated build is installed, Android refuses
an APK signed by the gomobile key alone (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`),
including one with a higher `versionCode` and one carrying its own lineage
from the gomobile key to another key. Updating from 0.2.0 keeps the vault,
its entries and biometric unlock. All of this was checked on an Android 15
(API 35) emulator.

Android 5.0 to 8.1 do not understand rotation. They check v1 and v2, which
the gomobile key signs, so a gomobile-signed APK can still replace the app
there. This was confirmed on an Android 7.0 (API 24) emulator. Users on those
versions are protected only by installing from the store page and checking
the published SHA-256.

A phone stays exposed until it installs a rotated build.

`apksigner` warns that before Android 12, capabilities of a signer that
appears in several apps' lineages could leak between those apps. The gomobile
key appears in every app signed with gomobile's default key, so on Android 9
to 11 another app whose lineage grants the gomobile key rollback might grant
it to this app too. This was not tested. Android's documentation also advises
against rotation on Android 12 and earlier because `checkSignatures` learns
about rotation only in Android 13; this app has no signature permissions or
companion apps, so `checkSignatures` does not affect it.

Losing the release key ends in-place updates: a further rotation has to be
signed by this key. The offline backup exists for that reason.

`adb shell run-as` no longer reaches the app's sandbox, and a debugger cannot
attach. Inspecting a sandbox now needs a local build with `debuggable="true"`,
which must not be signed with the release key or published.

The APK is still not an Android App Bundle or a Play release.

## Alternatives considered

**A new key without rotation.** It removes the gomobile key from the APK on
every Android version, but 0.1.0 and 0.2.0 could not update. Uninstalling
deletes the vault, and the app has no export or import.

**Rotation with apksigner's default target (v3.1, Android 13+).** Android 9
to 12 would keep seeing the gomobile key as the signer.

**Raise `minSdk` to 28 and drop v1/v2.** Fyne fixes the minimum at 21, and
phones on Android 5 to 8.1 would stay on the exposed 0.2.0 anyway.

**Grant rollback to the gomobile signer.** That lets an APK signed by the
gomobile key replace a rotated install again, which is the hole being closed;
`apksigner` warns against it for that reason.

**Regenerate the lineage on every build.** That needs the gomobile key and
the release key for every build anyway; a committed, pinned lineage is
reviewable and cannot drift.

**A hardware token (YubiKey PIV over PKCS#11).** Stronger custody, but it
needs the token at every build and more setup. The maintainer chose a file
and the Keychain for now.
