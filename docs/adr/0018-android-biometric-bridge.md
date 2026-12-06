# ADR-0018: Android biometric unlock through a Java bridge in classes2.dex

## Status

Accepted. The re-signing with gomobile's debug certificate described under
Consequences is replaced by [ADR-0019](0019-android-release-key-rotation.md):
the APK is now signed with a release key rotated from that certificate.

## Context

[ADR-0013](0013-biometric-unlock.md) settled what biometric unlock stores: the
derived vault key, never the master password. [ADR-0017](0017-android-phone-shell-and-lifecycle.md)
shipped the Android build with `biometrics.Unsupported`, because Fyne offers
no biometric API and nothing in Go can talk to `BiometricPrompt` directly.

Doing it on Android needs three things Go cannot provide by itself:

1. A `BiometricPrompt.AuthenticationCallback`. It is an abstract class, not an
   interface, so `java.lang.reflect.Proxy` cannot implement it, and Android's
   JNI does not support `DefineClass`. A real subclass has to exist as dex.
2. An Android Keystore key and a `Cipher` bound to the prompt through a
   `CryptoObject`. Those are plain Java calls, but many of them.
3. A thread that can wait for the prompt. The prompt runs on the Android main
   thread; Fyne's own UI runs on another, and `onNativeWindowRedrawNeeded`
   blocks the Android main thread until Fyne has drawn. Waiting for the main
   thread from Fyne's UI goroutine deadlocks.

The app must also stay small, local and free of network code, and the build
uses the pinned Fyne v1.7.2 packager, which knows nothing about extra Java.

## Decision

Write the Android side as one Java class,
`internal/platform/biometrics/java/com/syntrope/passwordmanager/biometric/Bridge.java`,
with only static methods that take and return primitives, strings and byte
arrays. `build/android/package.sh` compiles it on every build (`javac -source 8
-target 8 -Werror` against `android-35`, then `d8 --release --min-api 21`) and
adds the result to the APK as `classes2.dex`, next to gomobile's
`classes.dex`. Android has loaded secondary dex files natively since API 21, so
the class sits on the app's ordinary class path.

Go reaches it through cgo and JNI: `bridge_android.c` loads the class through
the Activity's own `ClassLoader` (the system class loader of a native-thread
does not see app classes) and calls the static methods. `fyne/driver.RunNative`
supplies the `JavaVM`, `JNIEnv` and Activity on a JVM-attached, locked OS
thread. Every call runs inside `PushLocalFrame`/`PopLocalFrame`, checks and
clears any pending Java exception, and passes text as UTF-16 (`NewString`), so
the debuggable build's CheckJNI never sees modified UTF-8. The vault key crosses
JNI as a byte array that both sides zero after use.

The Java side:

- creates a per-vault AES-256-GCM key in `AndroidKeyStore` with
  `setUserAuthenticationRequired(true)`,
  `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` and
  `setInvalidatedByBiometricEnrollment(true)`;
- shows `BiometricPrompt` with `BIOMETRIC_STRONG` and a `CryptoObject`, posted
  to the main looper, while the calling (non-main) thread waits on a latch
  with a timeout;
- keeps only the sealed blob in private `SharedPreferences` under an alias
  derived from the vault ID by SHA-256, so the file names no vault;
- maps `KeyPermanentlyInvalidatedException`, a missing key, a malformed blob
  and a failed GCM tag to one result, `INVALIDATED`, after which it deletes the
  entry;
- reports availability (`BiometricManager.canAuthenticate(BIOMETRIC_STRONG)`)
  and where the key lives (`KeyInfo.getSecurityLevel` on API 31+,
  `isInsideSecureHardware` on API 30), and opens
  `Settings.ACTION_BIOMETRIC_ENROLL`, falling back to the security settings.

Biometric unlock needs API 30 (Android 11): before it there is no
`setUserAuthenticationParameters` and no way to require a strong biometric
per use without also accepting the device credential. Older phones get a
modal saying so.

Go keeps all policy: `biometrics.AndroidKeystore` implements the same
`KeyStore` interface as Touch ID and Windows Hello, plus small optional
interfaces (availability, settings, invalidation check, per-vault tier,
localized prompt text). The UI shows a modal with the reason when biometrics
cannot be turned on, an "invalidated" message on the unlock screen, and a
one-time offer to re-enable after a master-password unlock. The prompt is
raised from `EnterMobileForeground`, not at window creation, so it never races
Activity start.

## Consequences

The APK gains one permission, `USE_BIOMETRIC`, and about 14 KB of dex. The
packaging script refuses any other permission, verifies that `classes2.dex`
defines the bridge class, and re-signs the APK after adding it. Re-signing
uses exactly the certificate Fyne signs with (gomobile's public debug key,
SHA-256 `7406e14b…6973846`, pinned in the script), otherwise 0.2.0 would not
install over 0.1.0 and keep its vault.

The biometric check is enforced by the Keystore, not by this process: code
in the app cannot unseal the vault key without a fresh strong biometric.

The bridge is a second language in the repository and is not covered by
`go test`. Its logic is deliberately thin (call Android, map results); the
mapping and all policy live in Go, where fakes test them. The Java itself is
checked by the compiler with `-Xlint:all -Werror` and exercised on an emulator.

The app's other text is English; the new biometric sentences follow the
phone's language (Ukrainian or English), as Fyne's own dialog buttons already
do.

## Alternatives considered

**AndroidX Biometric.** Rejected: it needs a `FragmentActivity`, while Fyne
runs a `NativeActivity`, and it would pull a dependency tree into an APK that
otherwise has none.

**gomobile bind / an `.aar`.** Rejected: `gomobile bind` produces a library for
a Java app to call Go, the opposite direction, and the Fyne packager cannot
merge an `.aar`.

**Load the dex at run time with `InMemoryDexClassLoader`.** Rejected: dynamic
code loading is a pattern packers and malware use and that scanners treat with
suspicion, and the dex would still have to be embedded somewhere.

**Pure JNI with no Java.** Not possible: the prompt callback is an abstract
class, and Android JNI cannot define classes.

**Accept the device PIN as a fallback (`DEVICE_CREDENTIAL`).** Rejected: the
master password is the fallback. Letting a 4-digit PIN release the vault key
would make the PIN the weakest way into the vault.
