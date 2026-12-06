# Android application implementation plan

Date: 2026-08-06

## Goal

Ship an installable Android debug APK that reuses the existing encrypted Go
vault, password generator, duress vault, clipboard clearing, auto-lock, and FSK
sender while presenting a phone-usable one-pane Fyne interface. Preserve the
desktop behavior and do not claim Android capabilities that are not actually
implemented.

## Product and design direction

The Android UI keeps the product's dark, refined, local-first visual language,
but changes the information architecture for touch: one pane at a time,
generous targets, a compact app bar, bottom navigation, list-to-detail
navigation, and no feature that depends on hover or desktop shortcuts. A phone
must never render the desktop rail beside a split list/detail view.

## Phase 0: documented APIs and constraints

Allowed APIs and patterns:

- `fyne.CurrentDevice().IsMobile()` and `fyne.CurrentDevice().Orientation()`
  from Fyne v2.8.0 (`fyne/device.go`).
- `fyne.Lifecycle.SetOnEnteredForeground`, `SetOnExitedForeground`,
  `SetOnStarted`, and `SetOnStopped` (`fyne/app.go`).
- Mobile navigation branch from Fyne's bundled demo
  (`fyne.io/fyne/v2@v2.8.0/cmd/fyne_demo/main.go:25`).
- Existing secret cleanup boundaries in `internal/ui/lifecycle.go`:
  `ExitForeground`, `EnterForeground`, `Shutdown`, and `ShutdownAfterDriver`.
- Existing responsive layout patterns in
  `internal/ui/security_screen.go` (`foldingColumns`) and
  `internal/ui/lifecycle.go` (`modalSize`).
- Pinned public CLI only: `.tools/fyne package --target android/arm64` from the
  main-package directory. Do not import `fyne.io/tools/.../internal/mobile`.
- A custom `cmd/password-manager/AndroidManifest.xml` is supported by the
  pinned builder (`goAndroidBuild` reads it beside the main package). It must
  retain `GoNativeActivity` and `android.app.lib_name` metadata.

Environment discovered locally:

- SDK: `$HOME/Library/Android/sdk` on the verified macOS host (or the caller's
  explicit `ANDROID_SDK_ROOT`)
- NDK: `27.1.12297006` (must be exported as `ANDROID_NDK_HOME`)
- Android Studio JBR: Java 21
- Pinned Fyne CLI: v1.7.2; library: v2.8.0
- Debug APK is supported now. Play AAB remains blocked by missing `bundletool`
  and user-owned release signing material.

Anti-pattern guards:

- Do not use mobile `--source-dir`; the pinned CLI rejects it.
- Do not ship Fyne's generated INTERNET or legacy external-storage
  permissions. FSK playback does not need `RECORD_AUDIO`.
- Do not treat mobile backgrounding as desktop focus loss with a grace period.
- Do not emit SOS on every Home/app-switch event.
- Do not promise callbacks or audio after force-stop/process kill.
- Do not store a vault key in preferences to imitate Android biometrics.
- Do not claim screen-capture prevention while Android `FLAG_SECURE` is absent.

## Phase 1: Android composition, lifecycle, and packaging

What to implement:

1. Add a testable mobile-device mode at the UI composition boundary using
   `fyne.CurrentDevice().IsMobile()`.
2. Route mobile lifecycle foreground/background callbacks directly to
   `EnterForeground`/`ExitForeground`; retain `WindowFocused`/
   `WindowUnfocused` on desktop.
3. Make the global 640x560 screen minimum desktop-only.
4. Add a minimal custom Android manifest beside the main package with no
   network, external-storage, or microphone permission.
5. Add `build/android/package.sh` and Make targets that read root VERSION,
   invoke the pinned CLI from `cmd/password-manager`, preserve source metadata,
   verify the APK signature/manifest, and place the result in `dist/`.

Verification:

- Lifecycle tests prove mobile background locks and wipes immediately while
  desktop focus grace remains unchanged.
- Android dependency resolution and `fyne package --target android/arm64`
  succeed with the discovered SDK/NDK.
- `apkanalyzer`/`aapt` shows no INTERNET, READ/WRITE_EXTERNAL_STORAGE, or
  RECORD_AUDIO permissions.

## Phase 2: phone-first vault and authentication UI

What to implement:

1. Add a mobile shell with compact app bar, single content pane, and bottom
   actions/navigation for Vault, Security, Preferences, and Lock.
2. Show the credential list as the primary vault view; selecting a credential
   replaces it with its detail and an explicit Back affordance. Never render
   the desktop rail or HSplit on mobile.
3. Keep add, generator, tag/category filtering, edit, delete, copy, reveal, and
   manual lock reachable with touch targets.
4. Use phone-safe auth/setup widths and scroll behavior at approximately
   360x640 logical pixels; preserve the desktop layout at 640x560 and above.
5. Keep security/preferences cards within the phone viewport and preserve
   secret ownership/wiping across navigation.

Verification:

- New mobile layout tests at 360x640 and 640x360 prove no minimum-width
  overflow and one-pane list/detail navigation.
- Existing desktop UI/layout tests remain green.
- Tests prove explicit manual duress lock still prepares before lock, clears
  secrets, and invokes the emitter exactly once.

Anti-pattern guards:

- Do not shrink the desktop HSplit until it fits; replace it with one-pane
  navigation.
- Do not rely on mouse hover, keyboard shortcuts, or system Back as the only
  way to leave a detail screen.
- Do not duplicate vault state in presentation-only navigation structs.

## Phase 3: Android behavior and honest capability boundaries

What to implement:

1. Preserve Android app-private storage via Fyne `Storage().RootURI()` and the
   existing FileStore; add architecture/behavior tests where feasible.
2. Keep clipboard timed clearing and immediate background clearing.
3. Keep Oto's Android Oboe/OpenSLES FSK sender enabled, but document that
   reliable Android alert initiation is the explicit in-app Lock action;
   Activity destroy is best effort and force-stop is impossible to guarantee.
4. Hide or label Android biometrics and screen guard as unavailable through the
   existing `Unsupported` adapters. Do not add insecure substitutes.

Verification:

- Cross-build selected packages for android/arm64.
- Existing clipboard, storage, duress, and acousticalert tests pass.
- Review packaged native libraries/ABIs and manifest permissions.

## Phase 4: documentation and regression gates

What to implement:

1. Document Android build/install, adb launch/log capture, data location,
   background locking, FSK limitations, unsupported biometrics/screen guard,
   debug signing, and the separate Play/AAB requirements.
2. Add Android packaging to Make help without changing current desktop targets.
3. Record the Android design/lifecycle decisions in an ADR or the relevant
   architecture/security documents.

Verification:

- Local Markdown links resolve.
- `gofmt`, `go mod tidy -diff`, `go mod verify`, full tests, full race tests,
  vet, architecture tests, and native desktop build pass.
- Android arm64 APK builds and `apksigner verify` passes.

### Phase 4 documentation outcome (2026-08-10)

- README and the how-to guide now contain copy-ready SDK/NDK/JBR setup,
  package/install/launch/logcat commands, app-private data inspection, and the
  exact debug arm64 artifact scope.
- Architecture, security, and threat-model references now distinguish Android
  immediate background locking, ordinary-background no-emit behavior,
  best-effort stopped playback, force-stop limits, and explicit Lock
  initiation while the process is alive.
- Android biometrics and `FLAG_SECURE` remain explicitly unsupported. The docs
  make no Play-readiness or speaker-to-microphone hardware-QA claim.
- ADR-0017 records the mobile shell, lifecycle, manifest, packaging, and
  capability decisions. `make help` already exposes `package-android` and
  `package-android-fast` without changing desktop targets.
- Build, full regression, APK, emulator/device, and physical audio results stay
  Phase 5 verification items and must be recorded only after they run.

## Phase 5: install and smoke verification

1. Start or repair a local API 35 arm64 AVD if possible; otherwise use an
   attached Android device.
2. Install with `adb install -r`, launch the package, capture logcat, and verify
   create/unlock/list/detail/lock/background flows.
3. Verify packaged manifest and SHA-256 checksum. Hardware speaker-to-
   microphone FSK reception remains a separate physical-device gate.

## Definition of done

The task is software-complete when a verified arm64 debug APK is produced,
the app is phone-usable at portrait and landscape sizes, Android backgrounding
immediately clears and locks secrets, desktop regressions remain green, and
documentation states the exact Android limitations. It is not Play-ready until
the user provides release signing material, `bundletool` is configured,
`FLAG_SECURE` is implemented, and real-device FSK QA is completed.

Update, 0.2.0: Android Keystore biometric unlock (Android 11+) has since been
implemented; see [ADR-0018](../adr/0018-android-biometric-bridge.md). The
"do not store a vault key in preferences" rule above still holds: only
Keystore-sealed ciphertext is stored.
