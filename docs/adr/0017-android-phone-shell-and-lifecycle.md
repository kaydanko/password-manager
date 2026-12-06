# ADR-0017: Use an explicit Android phone shell and lifecycle policy

## Status

Accepted. The biometric part is superseded by
[ADR-0018](0018-android-biometric-bridge.md): from 0.2.0 Android 11+ has
biometric unlock and the APK declares `USE_BIOMETRIC`. The debug signing and
`debuggable` artifact are superseded by
[ADR-0019](0019-android-release-key-rotation.md): the APK is signed with a
release key rotated from gomobile's debug key and is not debuggable.

## Context

The encrypted vault, application service, clipboard policy, and acoustic
sender are portable Go code, but the desktop presentation and lifecycle policy
are not directly portable to a phone. Shrinking the rail and split list/detail
view would leave narrow controls and mouse-oriented navigation. Android
foreground exit also represents an Activity leaving the screen, not the brief
desktop focus changes for which the existing grace period was designed.

Android adds security-sensitive platform constraints. Default Fyne packaging
can add permissions the local-only product does not need. A force-stop can kill
the process without a final callback. This version has no Android Keystore
biometric adapter and no native `FLAG_SECURE` bridge. Oto can build its Android
Oboe audio backend, but compilation alone does not qualify physical FSK
delivery.

## Decision

Resolve a testable mobile device mode at composition. Desktop retains its
640x560 minimum, rail, split vault view, focus-aware foreground grace, and
existing dialogs. Android receives a one-pane shell with bottom navigation,
list-to-detail/back navigation, phone-width authentication and dialogs, and
touch targets that do not depend on hover, shortcuts, or system Back.

Both presentations reuse the same controller, `VaultService`, PMV1 files,
`FileStore`, clipboard adapter, and acoustic protocol. Android resolves the
default vault directory through Fyne `Storage().RootURI()`, which maps to the
Activity's app-private `getFilesDir()/fyne` directory.

Treat Android foreground exit as an immediate security lock: invalidate work,
clear presented secrets and the clipboard, and lock the service. Ordinary Home
or app-switch emits no acoustic alert. If the duress vault was active, retain
only the already-encrypted `COMPROMISE`/`SOS` records until either foreground
return wipes them or a later stopped callback consumes them at most once.
Explicit in-app **Lock** remains the reliable initiation path while the process
is alive. A force-stop or process kill has no alert guarantee.

Package an arm64 debug APK from the main package with a custom manifest. The
manifest declares no permissions, disables `allowBackup` and
`fullBackupContent`, and retains only the Fyne native activity/library and
launcher metadata. The packaging script builds from an isolated snapshot and
publishes only after signature, manifest, backup-policy, icon, and permission
verification.

Compose `biometrics.Unsupported` and `screenguard.Unsupported` on Android.
Present those capabilities as unavailable; never store a vault key in
preferences or claim capture protection without a native implementation.

## Consequences

Android and desktop share security-critical code and encrypted data semantics
without forcing desktop layout assumptions onto a phone. Android backgrounding
has a simple, testable lock boundary, and ordinary task switching cannot emit a
duress sound. The APK needs no network, storage, microphone, or camera
permission.

The current artifact is debug-signed, arm64-only, and debuggable. It is not an
Android App Bundle or a Play-ready release. The pinned packager cannot express
the newer `dataExtractionRules` resource, so release backup hardening must be
revisited with a modern toolchain. Play distribution also requires
`bundletool`, user-owned release signing material and keystore handling.

Android has neither biometric unlock nor screenshot/recording exclusion.
Activity stopped playback remains best effort, force-stop cannot be handled,
and no real Android speaker-to-microphone FSK result is claimed despite the
packaged Oto/Oboe backend.

## Alternatives considered

**Reuse the desktop rail and split view at a smaller scale.** Rejected because
it preserves desktop interaction assumptions and creates minimum-width and
touch-target failures instead of a phone workflow.

**Emit whenever Android enters the background.** Rejected because Home and app
switch are ordinary reversible transitions; emitting would create false
emergencies and disclose the duress feature.

**Guarantee an alert from stopped or force-stop.** Rejected because Android
does not guarantee the process or callback survives force-stop. Documentation
and UI must not promise an impossible lifecycle property.

**Imitate biometrics with a key in preferences or claim manifest-only capture
protection.** Rejected because neither enforces the stated security property.
Unsupported capabilities remain explicit until native adapters exist.

**Ship Fyne's generated manifest unchanged.** Rejected because the app has no
network or external-storage feature, and FSK transmission is speaker output,
not microphone input. Unneeded permissions widen the trust boundary.
