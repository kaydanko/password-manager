# Security policy

Password manager v0.4 is a local-first desktop application with an Android
arm64 build. Its PMV1 vault uses Argon2id v1.3 and
XChaCha20-Poly1305, but the project has not received an independent
professional security audit. Do not treat it as audited software for
high-value or regulated secrets. How the vault and the acoustic alert fare
against quantum computers and model-assisted password guessing is in
[the security reference](docs/SECURITY.md#quantum-computers-and-ai-assisted-guessing).
Release manifests are signed with Ed25519 and ML-DSA-65; check both before
installing a download
([how to verify](docs/HOW_TO.md#verify-a-release-download)).

The Android APK is signed with the project's release key, rotated from the
public gomobile debug key that signed 0.1.0 and 0.2.0, and is not debuggable.
On Android 5.0 to 8.1 the rotation does not apply, so an APK signed with the
gomobile key can still replace the app there
([ADR-0019](docs/adr/0019-android-release-key-rotation.md)). Its only
Android permission is `USE_BIOMETRIC`; it has no network permission and
disables the manifest backup mechanisms supported by the pinned packager. It
is not a Play release.
Optional biometric unlock on Android 11+ stores only the derived vault key,
sealed by an Android Keystore key that requires a strong biometric check per
use and is invalidated when enrolled biometrics change. `FLAG_SECURE`
screen-capture blocking is not implemented. Acoustic output on Android has not completed a
physical speaker-to-microphone qualification.

## Report a vulnerability

Do not attach real vaults, master passwords, credentials, crash dumps, or
other secrets to a report.

For a report with sensitive exploit details, use the repository host's private
security-reporting feature when it is available. If it is not available,
contact a maintainer through a private channel before public disclosure. A
useful report includes the affected version, operating system, minimal
reproduction using synthetic data, impact, and any proposed remediation.

Non-sensitive hardening suggestions can use the normal issue tracker.

## Supported version

Only the current v0.4 development line receives fixes. Use a patched Go
toolchain, currently Go 1.26.5 or newer, when building from source.

## Detailed security documentation

- [Security properties and operational reference](docs/SECURITY.md)
- [Threat model and residual risks](docs/THREAT_MODEL.md)
- [Exact PMV1 binary format](docs/VAULT_FORMAT.md)
- [Acoustic alert protocol and receiver contract](docs/ACOUSTIC_ALERT_PROTOCOL.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Android build how-to](docs/HOW_TO.md#package-install-and-inspect-the-android-build)

The detailed documents are derived from the implementation and tests. If a
document and code ever disagree, treat that as a defect and verify the code
before relying on either statement.
