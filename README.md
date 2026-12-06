# Password manager

Password manager is a local-first password manager written in Go with a Fyne
interface. Version 0.2.0 supports desktop use and an installable Android arm64
debug build. It keeps an authenticated primary vault and an optional encrypted
decoy vault on the local device and does not require an account.

## Status

Implemented in v0.2:

- create, unlock, lock, and change the master password;
- add, edit, delete, search, and copy credentials;
- generate passwords with cryptographically secure randomness;
- configurable inactivity locking and conditional clipboard clearing;
- PMV1 encryption with Argon2id v1.3 and XChaCha20-Poly1305;
- atomic local persistence, encrypted previous-revision backup, and
  cooperative multi-process conflict detection;
- opt-in Touch ID unlock on macOS, Windows Hello unlock on Windows, and
  fingerprint or face unlock on Android 11 and newer (BiometricPrompt with
  `BIOMETRIC_STRONG`), storing only the derived vault key and never the
  master password;
- optional duress password that opens an automatically seeded, independently
  editable decoy vault without identifying it on the unlocked screen;
- optional acoustic duress alert to an already-paired listener, attempting to
  play encrypted `COMPROMISE` then `SOS` records after an explicit decoy-vault
  lock or an eligible application-close path;
- a phone-first Android shell with one-pane list/detail navigation, touch
  actions, and immediate locking when the app enters the background;
- a verified, debug-signed Android arm64 APK whose only permission is
  `USE_BIOMETRIC`, with no network permission and Android backup disabled;
- isolated, auto-exiting native QA mode.

Not implemented yet: network sync, browser extensions, import/export, or
master-password recovery. Android screen-capture blocking is unavailable, and
Android biometric unlock needs Android 11 (API 30) or newer: older phones are
told so and keep the master password. The Android artifact is debug-signed and arm64-only;
it is not a Play release. The macOS installer is ad-hoc signed rather than
Developer ID signed and notarized.

## Install on macOS

Build the installer from source with Go 1.26.5 or newer and the Xcode
command-line tools. The module's minimum version lets Go's automatic
toolchain selection use the verified Go 1.26.5 floor:

```sh
build/darwin/package.sh
```

This produces `dist/PasswordManager-<version>-macOS.dmg`. Open it and drag
**Password manager** to the Applications folder.

The bundle is a universal binary (Apple Silicon and Intel) and is ad-hoc code
signed. It is **not** signed with an Apple Developer ID and **not** notarized,
so there is no published download link: a DMG fetched from the internet would
be quarantined and refused by Gatekeeper. A DMG you build yourself carries no
quarantine flag and opens normally. If you copy one between machines, see
[Install a copied build](docs/HOW_TO.md#install-a-copied-build).

To run from source without packaging:

```sh
go mod download
go run ./cmd/password-manager
```

Linux builds also need a C compiler, OpenGL headers, and X11 development
headers. On Debian or Ubuntu:

```sh
sudo apt-get install gcc libasound2-dev libgl1-mesa-dev xorg-dev
```

The first launch creates `vault.pmv` in Fyne's private application storage
directory. A lost master password cannot be recovered; the unlock screen can
only offer to erase the vault and start a new one.

## Build and install on Android

The supported Android artifact is an arm64 debug APK. With Android Studio's
SDK, NDK `27.1.12297006`, JBR, and platform tools installed:

```sh
export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
export ANDROID_HOME="$ANDROID_SDK_ROOT"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_SDK_ROOT/ndk/27.1.12297006}"
export JAVA_HOME="${JAVA_HOME:-/Applications/Android Studio.app/Contents/jbr/Contents/Home}"
export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$PATH"

make package-android
apk="dist/PasswordManager-$(tr -d '[:space:]' < VERSION)-android-arm64-debug.apk"
adb install -r "$apk"
adb shell am start -W \
  -n com.syntrope.passwordmanager/org.golang.app.GoNativeActivity
```

The packaging script runs targeted tests, installs the pinned Fyne packaging
CLI, builds from an isolated source snapshot, verifies the APK signature and
manifest, compiles the Java biometric bridge into `classes2.dex`, re-signs
with the same gomobile debug certificate as 0.1.0 so the update installs over
an existing copy, refuses any permission other than `USE_BIOMETRIC`, and
publishes the artifact only after those checks pass. See
[Android build how-to](docs/HOW_TO.md#package-install-and-inspect-the-android-build)
for SDK requirements, log capture, and the exact security limitations.

## Development

```sh
gofmt -w .
go mod tidy
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
go build ./cmd/password-manager
```

CI also runs pinned `staticcheck` and `govulncheck`, both PMV1 fuzz targets,
native GUI builds on macOS, Linux, and Windows, and non-GUI cross-builds.

For an isolated native smoke launch:

```sh
qa_data_dir="$(mktemp -d)"
PASSWORD_MANAGER_QA_DATA_DIR="$qa_data_dir" \
  PASSWORD_MANAGER_QA_EXIT_AFTER=3s \
  go run ./cmd/password-manager
```

Both QA variables are required, the directory must be absolute, and the
launcher refuses the production and fallback data directories.

## Documentation

- [Getting started](docs/GETTING_STARTED.md) - build, run, and save a first
  credential.
- [How-to guide](docs/HOW_TO.md) - test, package and inspect Android/macOS
  builds, back up, restore, change the master password, run isolated QA, and
  troubleshoot.
- [Architecture](docs/ARCHITECTURE.md) - boundaries, data flow, lifecycle,
  and concurrency.
- [Threat model](docs/THREAT_MODEL.md) - assets, actors, trust boundaries,
  mitigations, and residual risks.
- [Security reference](docs/SECURITY.md) - security properties, KDF limits,
  clipboard and locking behavior, and reporting.
- [PMV1 vault format](docs/VAULT_FORMAT.md) - exact binary layout,
  validation, errors, and compatibility fixture.
- [Acoustic alert protocol](docs/ACOUSTIC_ALERT_PROTOCOL.md) - exact PMA1
  record, FSK framing, listener contract, and replay requirements.
- [Rules for coding agents](docs/AI_RULES.md) - security invariants and
  review gates for future changes.
- [Security policy](SECURITY.md) - short reporting and support summary.

## Known limitations

The minimum desktop content size is 640x560; Android uses a separate phone
layout. Clipboard owners, same-user malware, debuggers, keyloggers, screen
capture on Android/Linux, and privileged processes remain outside the
protection boundary. Go `string` values cannot be reliably zeroized. Windows
directory ACL hardening and directory flush durability are not implemented.
Duress access is intended to make an on-screen unlock believable; the second
encrypted file is detectable by filesystem inspection and is not a hidden
volume or a guarantee of plausible deniability. Acoustic alert playback is
audible and best effort. On Android, explicit in-app **Lock** is the reliable
initiation path while the process is alive; Home/app-switch never emits, a
later stopped callback is best effort, and force-stop cannot be handled.
Oto/Oboe is packaged, but no Android speaker-to-microphone hardware result is
claimed. Playback can also be defeated by mute, headphones or Bluetooth
routing, noise, receiver state, crash, or power loss, and it does not
authenticate the sender or notify arbitrary nearby devices.
See the [threat model](docs/THREAT_MODEL.md) for the full boundary.
