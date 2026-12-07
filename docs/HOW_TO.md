# How-to guide

[Documentation index](../README.md#documentation) |
[Getting started](GETTING_STARTED.md) |
[Security reference](SECURITY.md) |
[Acoustic alert protocol](ACOUSTIC_ALERT_PROTOCOL.md)

## Build and test

Build the native desktop executable:

```sh
go mod download
mkdir -p bin
go build -o ./bin/password-manager ./cmd/password-manager
```

Run the normal local gates:

```sh
gofmt -w .
go mod tidy
go mod verify
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
go build ./cmd/password-manager
```

The full analyzer, vulnerability, fuzz, native-platform, and cross-build gates
are defined in `.github/workflows/ci.yml`. Go 1.26.5 or newer is required; the
module's minimum version lets automatic toolchain selection use that verified
floor. Go 1.26.3 has known reachable standard-library advisories.

## Package, install, and inspect the Android build

The supported Android output is an arm64 APK signed with the project's release
key. It is not a Play release. Install Android Studio's SDK, NDK
`27.1.12297006`, JBR, build tools (including `apksigner` and `aapt`, or
`apkanalyzer`; the script uses the newest installed version), and platform
tools, and have the release keystore on the machine (see
[Android release key](#android-release-key) below). This macOS setup matches
the locally verified toolchain; override the paths on another host:

```sh
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
export ANDROID_HOME="$ANDROID_SDK_ROOT"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_SDK_ROOT/ndk/27.1.12297006}"
export JAVA_HOME="${JAVA_HOME:-/Applications/Android Studio.app/Contents/jbr/Contents/Home}"
export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$PATH"

make package-android
```

`make package-android` runs the targeted UI/bootstrap and architecture tests.
Use `make package-android-fast` only after equivalent gates have already
passed. Both targets install the pinned Fyne v1.7.2 packaging CLI, build from
an isolated source snapshot, and publish only a signature- and
manifest-verified artifact:

```text
dist/PasswordManager-<version>-android-arm64.apk
```

0.1.0 and 0.2.0 were named `…-android-arm64-debug.apk`; the name changed with
the signing key.

The verifier requires package `com.syntrope.passwordmanager`, the Fyne native
activity and library metadata, adaptive and round launcher icons, backup
disabled, `android:debuggable="false"`, a `versionCode` equal to the
main-package `FyneApp.toml` `Build`, and exactly one permission,
`USE_BIOMETRIC` (so no INTERNET, external-storage, or RECORD_AUDIO). FSK is
speaker output, so the sender does not need microphone permission.

The script also compiles the biometric bridge
(`internal/platform/biometrics/java`) with the JBR `javac` against
`platforms/android-35/android.jar`, dexes it with `d8`, adds it as
`classes2.dex`, and signs the APK again. Fyne signs with gomobile's debug key,
whose private half is public, so the script uses that key only as the old
signer in the committed lineage `build/android/signing-lineage.bin` and signs
with the release key as the current one. It stops unless:

- the lineage file matches its pinned SHA-256 and names exactly two signers,
  gomobile's certificate `7406e14b…6973846` and then the release certificate
  `091bba0c…bdb965cc`;
- the old signer keeps only the installed-data capability, so on Android 9
  and newer an APK signed with the gomobile key alone can neither update nor
  roll back the app;
- the signed APK has v1, v2 and v3 signatures, its v3 signer is the release
  certificate, Android 8.1 and older see the gomobile certificate, and there
  is no v3.1 block.

Rotation applies from Android 9 (`--rotation-min-sdk-version 28`). Android
5.0 to 8.1 read only the v1 and v2 signatures, which stay with the first
signer of the lineage, so on those versions the app still trusts gomobile's
key; see [ADR-0019](adr/0019-android-release-key-rotation.md). The script
needs `zip` and `openssl` on the path and the Android 35 platform installed.

### Android release key

The release key is a PKCS#12 keystore outside the repository, by default
`~/.config/syntrope/keys/password-manager-android.p12` with alias
`password-manager`; set `PASSWORD_MANAGER_ANDROID_KEYSTORE` to use another
path. The script refuses a keystore inside the repository or one that group
or other users can read. It takes the keystore password from the macOS
Keychain item `syntrope.password-manager.android-signing`; without that item
`apksigner` asks for it in the terminal. To check the key before a build:

```sh
security find-generic-password -s syntrope.password-manager.android-signing -w |
  keytool -list -v -storetype PKCS12 \
    -keystore ~/.config/syntrope/keys/password-manager-android.p12 \
    -alias password-manager | grep SHA256
```

The fingerprint must start `09:1B:BA:0C` and end `BD:B9:65:CC`; the full value
is `ANDROID_RELEASE_CERT_SHA256` in `build/android/package.sh`.

Keep an offline copy of the `.p12` file and its password, for example in the
password manager and on an encrypted drive. Android accepts an update only
from a key the installed copy trusts, so a lost key ends updates for existing
installs: people would have to uninstall, which deletes the vault, and
install again. A new key can be added later only by signing a new lineage
with the current one. If the key is stolen, whoever holds it can ship an
update that reads the vault after the next unlock, and Android has no remote
revocation.

Install and start the current artifact on an arm64 emulator or attached device:

```sh
apk="dist/PasswordManager-$(tr -d '[:space:]' < VERSION)-android-arm64.apk"
adb devices
adb install -r "$apk"
adb logcat -c
adb shell am start -W \
  -n com.syntrope.passwordmanager/org.golang.app.GoNativeActivity

app_pid="$(adb shell pidof -s com.syntrope.passwordmanager | tr -d '\r')"
adb logcat --pid="$app_pid" -v threadtime
```

Stop the final command with Ctrl-C. Before sharing logs, inspect them and
remove device identifiers or synthetic test inputs; use test credentials, never
real ones, on a device you are debugging.

The vault and Fyne preferences use Fyne's `getFilesDir()/fyne` root inside the
Android app sandbox, normally
`/data/user/0/com.syntrope.passwordmanager/files/fyne`. No storage permission
is requested. The APK is not debuggable, so `adb shell run-as
com.syntrope.passwordmanager` is refused and a development host cannot read
the sandbox; 0.1.0 and 0.2.0 were debuggable and allowed it. To inspect files
on an emulator, set `android:debuggable="true"` in a local copy of
`cmd/password-manager/AndroidManifest.xml` and package it with Fyne by hand.
Such a build carries only gomobile's signature, so it installs only where the
release build is not installed, and `build/android/package.sh` refuses to
sign it.

The manifest sets both `allowBackup` and `fullBackupContent` to false; the pinned packager
cannot compile Android's newer `dataExtractionRules` resource, so release
hardening must revisit backup policy with a modern release toolchain.

Android backgrounding is a security lock, not an acoustic-alert trigger. Home
or app-switch immediately invalidates work, clears presented secrets and the
clipboard, and locks the vault. Returning keeps it locked and cancels any
pending duress-exit alert. If Android later delivers the stopped callback
without a return, an alert prepared while the duress vault was active is
attempted once, best effort. A force-stop/process kill need not deliver any
callback and cannot guarantee audio. Explicit in-app **Lock** is therefore the
reliable alert-initiation path while the process is alive; physical delivery is
still not guaranteed.

Biometric unlock on Android needs Android 11 or newer and a fingerprint or
face that Android rates `BIOMETRIC_STRONG`. To try it on an emulator (API 30+
image), set a screen lock and enrol a fingerprint, then answer each prompt
from the host:

```sh
adb shell locksettings set-pin 1234
adb shell am start -a android.settings.BIOMETRIC_ENROLL
# Touch the virtual sensor whenever the enrolment or the app asks for it:
adb -e emu finger touch 1
# A finger that is not enrolled fails the check:
adb -e emu finger touch 2
```

Adding a second fingerprint afterwards invalidates the key: the next unlock
screen says biometric unlock was turned off and, after the master password,
offers to turn it back on. Android screen-capture exclusion is deliberately
shown as unavailable: there is no Android `FLAG_SECURE` integration. Oto's
Android Oboe backend is packaged for FSK playback, but this repository has not
qualified a real Android speaker-to-microphone path.

An Android App Bundle is not produced. A Play release would still need
`bundletool`, a decision on Play App Signing for the release key, release
manifest review, `FLAG_SECURE`, and physical-device FSK QA.

## Package the macOS installer

```sh
build/darwin/package.sh
```

The script runs the test and vet gates, regenerates the application, interface,
and installer icons from `logo-app.png`, builds arm64 and x86_64 executables
and joins them with `lipo`, packages the bundle through the pinned Fyne CLI,
corrects the bundle metadata, ad-hoc signs the result, and writes a compressed
disk image:

```text
dist/PasswordManager-<version>-macOS.dmg
dist/Password manager.app
```

Pass `--skip-tests` to reuse gates you already ran. The version comes from the
`VERSION` file. `fyne package` rewrites `FyneApp.toml` to bump its build
number; the script restores the tracked file, so a successful run leaves no
working-tree diff.

The `.app` is built from a prebuilt universal binary, so the script must apply
the build tags `fyne build` would have applied itself. `migrated_fynedo`
matters in particular: a release build skips the runtime `FyneApp.toml`
fallback, so without that tag the packaged app logs a "not been migrated to
the fyne.Do threading model" warning on every launch.

Verify the packaged bundle before shipping it:

```sh
codesign --verify --deep --strict --verbose=2 "dist/Password manager.app"
lipo -info "dist/Password manager.app/Contents/MacOS/password-manager"
```

Then run the native launch smoke against the packaged binary, which CI cannot
do because it needs a real window server:

```sh
PASSWORD_MANAGER_QA_DATA_DIR="$(mktemp -d)" PASSWORD_MANAGER_QA_EXIT_AFTER=5s \
  "dist/Password manager.app/Contents/MacOS/password-manager"
```

## Package the Windows build

```sh
build/windows/package.sh
```

Runs natively on Windows, and cross-compiles from macOS or Linux when
mingw-w64 is installed (`brew install mingw-w64`, or
`sudo apt-get install gcc-mingw-w64`). Fyne needs CGO, so a C toolchain for
the target is required either way.

Before compiling, the script embeds Windows resources into the executable with
a pinned `go-winres`, driven by `winres/winres.json`:

- the Syntrope icon at six resolutions, so Explorer, the taskbar, and Alt-Tab
  show the mark rather than a generic executable icon;
- version metadata visible under **Properties > Details** (company, product,
  copyright);
- an application manifest declaring per-monitor v2 DPI awareness, without
  which Fyne renders blurred on high-DPI displays.

The generated `rsrc_windows_amd64.syso` is a build artifact, not source. Its
name restricts it to windows/amd64, so a macOS or Linux build never links it,
and the script deletes it afterwards so a stale copy cannot be picked up.

The output is `dist/PasswordManager-<version>-windows-amd64-setup.exe` when
NSIS is available, and a portable `.zip` containing the same executable
otherwise.

### makensis aborts with std::bad_alloc on Apple silicon

Building a Unicode installer with Homebrew's `makensis` aborts while writing
the language tables. The packaging script detects this and retries the same
command under `lldb`, which completes and produces a byte-valid installer, so
no action is normally needed.

What the bisection established, in case it resurfaces:

- an ANSI installer (`Unicode false`) builds fine, so the failure is specific
  to the Unicode output path;
- 3.11 and 3.12 fail identically, from the bottle and from a source build, so
  it is not a version regression or a bad bottle;
- stubs and language files are present and valid;
- it is not caused by environment variables, ASLR, `MallocNanoZone`, or
  resource limits — each was tested and ruled out;
- the failure is fully deterministic outside a debugger and never occurs
  inside one.

Switching to `Unicode false` would also avoid the crash and is deliberately
not done: an ANSI installer mangles non-ASCII install paths and UI text.
Windows and Linux hosts use the plain path and never reach the retry.

## Install a copied build

A DMG you build locally is not quarantined and opens normally. macOS attaches
`com.apple.quarantine` to files that arrive over the network or from another
machine, and Gatekeeper refuses an ad-hoc signed, un-notarized app that carries
it, usually reporting that the app "is damaged".

That message is about the missing Developer ID signature and notarization, not
about vault corruption. To open a copied build, either right-click the app and
choose **Open** once, or clear the flag explicitly:

```sh
xattr -d com.apple.quarantine "/Applications/Password manager.app"
```

Only do that for a build whose origin you trust: one you built yourself, or a
release download whose signatures you checked as described in
[Verify a release download](#verify-a-release-download). The project has no
Apple Developer ID certificate, so release DMGs are not notarized and need
this step too.

## Verify a release download

Releases signed under
[ADR-0021](adr/0021-hybrid-post-quantum-release-signatures.md) publish
`SHA256SUMS` with two signatures, `SHA256SUMS.ed25519.sig` and
`SHA256SUMS.mldsa65.sig`. Download all three next to the artefact. Take the
two public keys from this repository (`build/releasesign/keys/`), not from
the release page, and compare their fingerprints with the ones in
[the security reference](SECURITY.md#release-signatures).

With Go 1.27 or newer and a checkout of the repository:

```sh
cd build/releasesign
go run . fingerprint
go run . verify /path/to/download/SHA256SUMS
```

With OpenSSL 3.5 or newer, from the download directory, where `KEYS` is the
repository's `build/releasesign/keys`:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey "$KEYS/release-ed25519.pub.pem" \
  -in SHA256SUMS -sigfile SHA256SUMS.ed25519.sig
openssl pkeyutl -verify -rawin -pubin -inkey "$KEYS/release-mldsa65.pub.pem" \
  -in SHA256SUMS -sigfile SHA256SUMS.mldsa65.sig
openssl pkey -pubin -in "$KEYS/release-mldsa65.pub.pem" -outform DER | shasum -a 256
```

Both commands must print `Signature Verified Successfully`. Then check the
artefact itself:

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
```

If either signature fails, do not install the download.

### A download from store.syntrope.app

The store serves the same bytes as the GitHub release under shorter names,
such as `password-manager-0.4.0.dmg` for `PasswordManager-0.4.0-macOS.dmg`,
so `shasum -c` finds nothing to check. Take `SHA256SUMS` and both `.sig`
files from the GitHub release of the same version, verify the signatures as
above, then look the file's hash up in the list:

```sh
grep "$(shasum -a 256 password-manager-0.4.0.dmg | cut -d ' ' -f 1)" SHA256SUMS
```

On Windows, in PowerShell:

```powershell
Select-String -Path SHA256SUMS -Pattern (Get-FileHash password-manager-0.4.0.exe).Hash.ToLower()
```

The command must print the line for your platform, for example
`PasswordManager-0.4.0-macOS.dmg`. If it prints nothing, the file is not part
of the signed release: do not install it.

## Sign a release

The maintainer signs once per release, after building every artefact into
`dist/`:

```sh
make release-sums
make release-sign
make release-verify
```

`release-sign` reads the private keys from
`~/.config/syntrope/keys/release-signing`, or from `RELEASE_KEYS=dir`, and
refuses a directory inside the repository, a key file other users can read,
or keys that do not match the committed public keys. Publish `SHA256SUMS`
and both `.sig` files with the artefacts.

The keys are made once, offline, and never replaced without announcing the
new fingerprints through a channel people already trust:

```sh
cd build/releasesign
go run . keygen -dir ~/.config/syntrope/keys/release-signing
cp ~/.config/syntrope/keys/release-signing/*.pub.pem keys/
go run . fingerprint
```

Commit the two `.pub.pem` files, copy the printed fingerprints into
[the security reference](SECURITY.md#release-signatures), and keep an offline
copy of the two `.key.pem` files, for example on an encrypted drive. A lost
key means new keys and new pins; a stolen one lets the holder sign releases
that verify until the pins change.

## Back up the encrypted vault

1. Open **Security & backup** and copy the displayed
   `vault.pmv.backup` path. The primary `vault.pmv` is in the same directory.
2. Lock and fully quit Password manager so an external copy cannot race a save.
3. Copy `vault.pmv` to trusted backup storage without transforming its bytes.
   You may also copy `vault.pmv.backup` as a second independent revision.

Both files are encrypted PMV1 containers, but filenames and metadata can still
reveal that a vault exists. Preserve private filesystem permissions. A backup
does not recover a forgotten password, and each ciphertext needs the password
under which it was sealed.

## Restore encrypted ciphertext

1. Fully quit Password manager.
2. Preserve the current `vault.pmv` under a different name outside the app
   directory. Do not overwrite your only copy.
3. Copy the chosen PMV1 backup bytes to `vault.pmv` in the same private app
   directory. If using the automatic backup, copy `vault.pmv.backup`; do not
   merely rename it while the app may be running.
4. On POSIX systems, restrict the restored file to the current user:

   ```sh
   chmod 600 /absolute/path/to/vault.pmv
   ```

5. Start Password manager and unlock with the master password that protected that
   revision.

If the restored file is malformed, from a newer format, or protected by a
different password, the app refuses to open it. On Windows, use a user-private
directory with an appropriate inherited DACL; POSIX mode commands do not
configure Windows ACLs.

## Change the master password

1. Unlock the vault and open **Security & backup**.
2. Enter and confirm a new password of at least 12 characters. The line under
   the field says whether it is too easy to guess (refused), could be
   stronger, or shows no common pattern. Four or more unrelated words work
   well. The check knows English words only, so a Ukrainian phrase can pass
   it and still be easy to guess.
3. Choose **Change master password** and wait for the success result before
   closing the app.

The operation derives a new key from a fresh salt and publishes independently
encrypted backup and primary files. After success, neither opens with the old
password. If an error says the primary is visible but durability is uncertain,
keep the app open and make another backup soon.

## Configure and edit duress access

1. Unlock the primary vault and open **Security & Backup**.
2. In **Duress access**, choose **Set up duress password**.
3. Enter a distinct password of at least 12 characters in both fields. It
   must pass the same guessability check as the master password.
4. Choose **Create decoy vault** and wait for local encryption to finish.
5. Lock the app, then unlock with the duress password to inspect the generated
   credentials.
6. Add, edit, or delete entries normally. These changes save only to the
   encrypted decoy vault and remain available on the next duress unlock.

The unlocked decoy screen is intentionally not labelled. Touch ID and Windows
Hello remain tied to the primary vault. Duress access is designed for a
believable on-screen unlock; the additional encrypted files remain detectable
to someone who can inspect the application data directory.

## Pair an acoustic duress-alert listener

Password manager has local vaults, not an online account. In this feature,
"logout" means choosing **Lock vault** while the duress vault is open.

Before pairing, install a compatible receiver on a second device. It must
generate and retain its own X25519 private key, generate a random 32-byte
pairing secret, show both the public key and the secret as one 64-byte
Base64URL pairing code, have microphone permission, and remain awake,
running, and actively listening. This repository does not include that
receiver.

1. Unlock the **primary** vault and open **Security & Backup**. The pairing
   controls are intentionally hidden inside the duress vault.
2. Type or paste the receiver's pairing code into **Pairing code**. Take it
   from the receiver's own screen: the code is a secret, so do not send it
   through chat, email, or a cloud clipboard. Never paste a private, vault, or
   master key.
3. Choose **Pair receiver**. Password manager checks the public key and the
   secret, generates a fresh random 16-byte device ID, stores the pairing code,
   the device ID, and the enabled flag in Fyne preferences, and enables
   alerts. The entry is cleared and the code is not shown again.
4. Use **Disable alerts** to retain the pairing without emitting. Re-enabling
   reuses the validated pairing; re-pairing replaces the code and creates a new
   device ID. A pairing made before PMA2 (a 43- or 44-character public key)
   was removed on update; pair the receiver again with its new code.
5. With the duress vault open, choose **Lock vault** to attempt one alert, or
   use an eligible application-close path. On Android, that means leaving the
   foreground while the duress vault is active and Android later delivering
   stopped without a foreground return. The app first clears and locks local
   secrets, then attempts `COMPROMISE` followed by `SOS` with a three-second
   playback deadline.

There is deliberately no **Test SOS** action because a listener could treat it
as a real emergency. A cancelled dirty-vault lock emits nothing. Primary-vault
locks, biometric or failed unlocks, inactivity auto-lock, and ordinary focus
loss/background handling play nothing. Android backgrounding is the lifecycle
exception: it caches only the encrypted pair before locking, wipes it on
foreground return, and may attempt it from a later stopped callback. See the
[Android lifecycle rules](#package-install-and-inspect-the-android-build).
Outside that pending-cache path, once a security lock clears the duress session,
a later close has no alert to attempt.

The sound is audible and delivery is best effort. Mute, low volume, headphones
or Bluetooth routing, distance, noise, microphone filtering, receiver
permission or sleep state, force-kill, crash, power loss, and OS shutdown
deadlines can prevent reception. HPKE in PSK mode protects confidentiality and
ciphertext integrity for a receiver that holds both the private key and the
pairing secret, and a recording stays unreadable if only the public key is
later broken. Anyone with the pairing code can still create an alert, and the
receiver cannot tell which paired device sent it. The listener must apply a
timestamp window and deduplicate replayed `(device ID, event ID, kind)`
tuples. See the
[exact protocol and receiver contract](ACOUSTIC_ALERT_PROTOCOL.md).

## Run an isolated QA launch

Use both environment variables and an absolute fresh directory:

```sh
qa_data_dir="$(mktemp -d)"
PASSWORD_MANAGER_QA_DATA_DIR="$qa_data_dir" \
  PASSWORD_MANAGER_QA_EXIT_AFTER=3s \
  go run ./cmd/password-manager
```

QA mode uses the separate application ID
`com.syntrope.passwordmanager.qa`, rejects known production/fallback
directories, and exits after the positive Go duration. Setting only one
variable, using a relative path, or targeting production storage fails closed.

The smoke proves startup, native event-loop entry, timed cleanup, and isolated
storage selection. It does not automate visual assertions or create a vault.

## Troubleshoot

### Build fails on Linux with OpenGL, X11 or Wayland errors

Install the native dependencies and retry:

```sh
sudo apt-get update
sudo apt-get install gcc libasound2-dev libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev
```

### Build fails on Windows with a CGO compiler error

Install MinGW-w64, put its `gcc` on `PATH`, and confirm `CGO_ENABLED=1` before
building the Fyne executable.

### The password does not unlock the vault

Check that you selected the intended `vault.pmv` revision and password. Password
manager intentionally reports wrong passwords and authenticated tampering the
same way. There is no recovery path.

If the master password is genuinely lost, the credentials are gone: the key is
derived from that password alone, so no one — including this application — can
decrypt the file. The only way back into the app is to start over. Choose
**Forgot your master password?** on the unlock screen, confirm the warning, and
enter a new master password. That permanently erases `vault.pmv`,
`vault.pmv.backup`, and every credential in them, and removes any enrolled
Touch ID or Windows Hello key, which only opened the erased vault. Nothing is
erased until you submit the new password, so you can leave that screen at any
point. Make an external copy of the ciphertext first if you want to keep the
chance of remembering the password later.

### The app reports a concurrent modification

Another cooperating process changed the ciphertext after this process loaded
it. Keep the unsaved copy open only long enough to record needed changes, then
discard and lock, close other instances, and unlock the newest primary.

### The app reports a durability warning

The requested primary is already visible and authoritative, but a final
durability step failed. Keep the app open, make an external encrypted backup,
and retry a save. Do not replace the primary with the automatic backup merely
because the operation returned a warning.

### The app reports that the backup changed but the primary did not

This is a partial publication. The existing primary remains authoritative.
Retry while the vault is still open. For a password change, the old password
and old primary remain authoritative until a new primary is published.

### Clipboard content did not clear

Password manager clears only content that still matches the secret it wrote. If you
or another app replaced the clipboard, the timer intentionally leaves the new
content alone. Clipboard history or sync services may retain their own copies.
