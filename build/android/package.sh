#!/usr/bin/env bash
#
# Builds, signs and verifies the arm64 Android APK.
#
# Output: dist/PasswordManager-<version>-android-arm64.apk
#
# Usage: build/android/package.sh [--skip-tests]
#
# Signing needs the release key (docs/adr/0019-android-release-key-rotation.md):
# a PKCS#12 keystore at $PASSWORD_MANAGER_ANDROID_KEYSTORE, by default
# ~/.config/syntrope/keys/password-manager-android.p12, never inside this
# repository. Its password is read from the macOS Keychain item named by
# ANDROID_KEYCHAIN_SERVICE below; without that item apksigner asks for it on
# the terminal.

set -euo pipefail

readonly FYNE_TOOLS_VERSION="v1.7.2"
readonly APP_NAME="Password manager"
readonly APP_ID="com.syntrope.passwordmanager"
readonly NDK_VERSION="27.1.12297006"
readonly ANDROID_ELF_PAGE_SIZE=16384
# The biometric bridge (BiometricPrompt + Android Keystore) is Java compiled
# against this platform and shipped as classes2.dex beside gomobile's
# classes.dex. Its code checks Build.VERSION at run time, so the compile
# platform only has to be at least API 30.
readonly ANDROID_JAVA_PLATFORM="android-35"
readonly BRIDGE_CLASS_DESCRIPTOR="Lcom/syntrope/passwordmanager/biometric/Bridge;"
# Fyne signs every APK with gomobile's fixed debug key, whose private half is
# printed in Fyne's source, so anyone can sign with it. 0.1.0 and 0.2.0 were
# shipped with it. This is the SHA-256 of that legacy certificate.
readonly ANDROID_LEGACY_CERT_SHA256="7406e14b77b33749bdd9a52204f99c25ba1e88563a75ebf9c9f4c853e6973846"
# The APK is now signed with our own release key. Its certificate:
readonly ANDROID_RELEASE_CERT_SHA256="091bba0cdffbe3359f35a73abcb7bb0c64d24928f7cc43bc9cb74ad8bdb965cc"
readonly ANDROID_RELEASE_KEY_ALIAS="password-manager"
readonly ANDROID_KEYCHAIN_SERVICE="syntrope.password-manager.android-signing"
# APK Signature Scheme v3 proof of rotation from the legacy certificate to the
# release one (apksigner rotate). It holds two certificates and one signature,
# no private key. The legacy signer keeps only the installed-data capability,
# so 0.1.0 and 0.2.0 update in place with their vault; without rollback, an APK
# signed by the legacy key alone is refused over a rotated install.
readonly ANDROID_SIGNING_LINEAGE_SHA256="f6edcc639b2f267c27981ed84e7913c67e9998019cf71834345471af96ff61cc"
# Rotation is a v3 feature (Android 9, API 28). apksigner's default would put
# the release key only in a v3.1 block for Android 13+, leaving Android 9-12
# on the legacy key. Android 5-8.1 verify only v1/v2, which apksigner signs
# with the oldest signer in the lineage, the legacy key.
readonly ANDROID_ROTATION_MIN_SDK=28
# The app promises it never goes online: the only permission it may hold is
# the one BiometricPrompt needs.
readonly ALLOWED_ANDROID_PERMISSIONS="android.permission.USE_BIOMETRIC"

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
main_directory="$repository_root/cmd/password-manager"
manifest="$main_directory/AndroidManifest.xml"
main_metadata="$main_directory/FyneApp.toml"
bridge_source_directory="$repository_root/internal/platform/biometrics/java"
tools_directory="$repository_root/.tools"
distribution_directory="$repository_root/dist"

skip_tests=0
for argument in "$@"; do
	case "$argument" in
	--skip-tests) skip_tests=1 ;;
	*)
		printf 'unknown argument: %s\n' "$argument" >&2
		exit 2
		;;
	esac
done

version="$(tr -d '[:space:]' < "$repository_root/VERSION")"
if ! [[ "$version" =~ ^[0-9]+([.][0-9]+){0,2}$ ]]; then
	printf 'VERSION must contain a non-empty semantic version, got %q.\n' "$version" >&2
	exit 1
fi

if [ -z "${ANDROID_HOME:-}" ]; then
	if [ -n "${ANDROID_SDK_ROOT:-}" ]; then
		ANDROID_HOME="$ANDROID_SDK_ROOT"
	elif [ "$(uname -s)" = "Darwin" ]; then
		ANDROID_HOME="${HOME:?}/Library/Android/sdk"
	else
		ANDROID_HOME="${HOME:?}/Android/Sdk"
	fi
fi
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_SDK_ROOT/ndk/$NDK_VERSION}"

if [ -z "${JAVA_HOME:-}" ]; then
	case "$(uname -s)" in
	Darwin)
		JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
		;;
	Linux)
		JAVA_HOME="/opt/android-studio/jbr"
		;;
	esac
fi

for required_directory in "$ANDROID_SDK_ROOT" "$ANDROID_NDK_HOME" "${JAVA_HOME:-}"; do
	if [ -z "$required_directory" ] || [ ! -d "$required_directory" ]; then
		printf 'required Android build directory is unavailable: %s\n' "$required_directory" >&2
		exit 1
	fi
done

export ANDROID_HOME ANDROID_SDK_ROOT ANDROID_NDK_HOME JAVA_HOME
export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/platform-tools:$PATH"

artifact="$distribution_directory/PasswordManager-$version-android-arm64.apk"

signing_lineage="$repository_root/build/android/signing-lineage.bin"
if [ ! -f "$signing_lineage" ]; then
	printf 'signing lineage is missing: %s\n' "$signing_lineage" >&2
	exit 1
fi
lineage_digest="$(shasum -a 256 "$signing_lineage" | awk '{ print $1 }')"
if [ "$lineage_digest" != "$ANDROID_SIGNING_LINEAGE_SHA256" ]; then
	printf 'signing lineage digest %s does not match the pinned %s.\n' \
		"$lineage_digest" "$ANDROID_SIGNING_LINEAGE_SHA256" >&2
	exit 1
fi
release_keystore="${PASSWORD_MANAGER_ANDROID_KEYSTORE:-${HOME:?}/.config/syntrope/keys/password-manager-android.p12}"
if [ ! -f "$release_keystore" ]; then
	printf 'release keystore not found: %s\n' "$release_keystore" >&2
	printf 'Set PASSWORD_MANAGER_ANDROID_KEYSTORE; see docs/HOW_TO.md.\n' >&2
	exit 1
fi
release_keystore="$(cd "$(dirname "$release_keystore")" && pwd -P)/$(basename "$release_keystore")"
case "$release_keystore" in
"$(cd "$repository_root" && pwd -P)"/*)
	printf 'release keystore must live outside the repository: %s\n' \
		"$release_keystore" >&2
	exit 1
	;;
esac
if [ "$(uname -s)" = "Darwin" ]; then
	keystore_mode="$(stat -f %Lp "$release_keystore")"
else
	keystore_mode="$(stat -c %a "$release_keystore")"
fi
if (((8#$keystore_mode & 8#077) != 0)); then
	printf 'release keystore is readable by others (mode %s); chmod 600 it.\n' \
		"$keystore_mode" >&2
	exit 1
fi
keystore_password_source="terminal"
if command -v security >/dev/null 2>&1 &&
	security find-generic-password -s "$ANDROID_KEYCHAIN_SERVICE" >/dev/null 2>&1; then
	keystore_password_source="keychain"
fi

manifest_version="$(sed -n 's/.*android:versionName="\([^"]*\)".*/\1/p' "$manifest" | head -1)"
if [ "$manifest_version" != "$version" ]; then
	printf 'AndroidManifest.xml version %q does not match VERSION %q.\n' \
		"$manifest_version" "$version" >&2
	exit 1
fi
version_code="$(sed -n 's/.*android:versionCode="\([^"]*\)".*/\1/p' "$manifest" | head -1)"
if ! [[ "$version_code" =~ ^[1-9][0-9]*$ ]]; then
	printf 'AndroidManifest.xml versionCode must be a positive integer, got %q.\n' \
		"$version_code" >&2
	exit 1
fi
if ! grep -Eq "^Build = $version_code\$" "$main_metadata"; then
	printf 'cmd/password-manager/FyneApp.toml Build must equal versionCode %s.\n' \
		"$version_code" >&2
	exit 1
fi
source_permissions="$(
	grep -Eo '<uses-permission[^>]*android:name="[^"]*"' "$manifest" |
		sed 's/.*android:name="\([^"]*\)"/\1/' | sort -u
)"
if [ "$source_permissions" != "$ALLOWED_ANDROID_PERMISSIONS" ]; then
	printf 'AndroidManifest.xml must declare exactly %s, got: %s\n' \
		"$ALLOWED_ANDROID_PERMISSIONS" "${source_permissions:-nothing}" >&2
	exit 1
fi
for required_manifest_text in \
	'package="com.syntrope.passwordmanager"' \
	'android:allowBackup="false"' \
	'android:debuggable="false"' \
	'android:fullBackupContent="false"' \
	'android:icon="@mipmap/ic_launcher"' \
	'android:roundIcon="@mipmap/ic_launcher_round"' \
	'android:name="org.golang.app.GoNativeActivity"' \
	'android:name="android.app.lib_name"' \
	'android:value="Password_manager"'; do
	if ! grep -Fq "$required_manifest_text" "$manifest"; then
		printf 'AndroidManifest.xml is missing required metadata: %s\n' \
			"$required_manifest_text" >&2
		exit 1
	fi
done
if grep -Eq 'android:debuggable="(true|1)"' "$manifest"; then
	printf 'AndroidManifest.xml must not be debuggable.\n' >&2
	exit 1
fi
for forbidden in \
	android.permission.INTERNET \
	android.permission.READ_EXTERNAL_STORAGE \
	android.permission.WRITE_EXTERNAL_STORAGE \
	android.permission.RECORD_AUDIO; do
	if grep -Fq "$forbidden" "$manifest"; then
		printf 'forbidden Android permission declared in source manifest: %s\n' \
			"$forbidden" >&2
		exit 1
	fi
done
if [ ! -f "$main_metadata" ]; then
	printf 'Main-package FyneApp.toml is required for the pinned aapt2 path.\n' >&2
	exit 1
fi
for required_metadata_text in \
	'[AdaptiveIcon]' \
	'Foreground = "../../assets/logo-mark-transparent.png"' \
	'Background = "../../assets/Icon.png"'; do
	if ! grep -Fq "$required_metadata_text" "$main_metadata"; then
		printf 'Main-package FyneApp.toml is missing required metadata: %s\n' \
			"$required_metadata_text" >&2
		exit 1
	fi
done

apksigner="$(find "$ANDROID_SDK_ROOT/build-tools" -mindepth 2 -maxdepth 2 -type f -name apksigner 2>/dev/null | sort | tail -1)"
if [ -z "$apksigner" ] || [ ! -x "$apksigner" ]; then
	printf 'apksigner is required; refusing to produce an unverified APK.\n' >&2
	exit 1
fi
zipalign="$(find "$ANDROID_SDK_ROOT/build-tools" -mindepth 2 -maxdepth 2 -type f -name zipalign 2>/dev/null | sort | tail -1)"
if [ -z "$zipalign" ] || [ ! -x "$zipalign" ]; then
	printf 'zipalign is required; refusing to produce an unaligned APK.\n' >&2
	exit 1
fi
aapt="$(find "$ANDROID_SDK_ROOT/build-tools" -mindepth 2 -maxdepth 2 -type f -name aapt 2>/dev/null | sort | tail -1)"
apkanalyzer="$(find "$ANDROID_SDK_ROOT/cmdline-tools" -type f -name apkanalyzer 2>/dev/null | sort | tail -1)"
if [ -z "$aapt" ] && [ -z "$apkanalyzer" ]; then
	printf 'aapt or apkanalyzer is required; refusing to produce an unverified APK.\n' >&2
	exit 1
fi
llvm_readelf="$(find "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt" \( -type f -o -type l \) \( -name llvm-readelf -o -name llvm-readelf.exe \) 2>/dev/null | sort | tail -1)"
if [ -z "$llvm_readelf" ] || [ ! -x "$llvm_readelf" ]; then
	printf 'NDK llvm-readelf is required; refusing to publish an APK with unverified ELF alignment.\n' >&2
	exit 1
fi
if ! command -v unzip >/dev/null 2>&1; then
	printf 'unzip is required; refusing to publish an APK with unverified native libraries.\n' >&2
	exit 1
fi
android_jar="$ANDROID_SDK_ROOT/platforms/$ANDROID_JAVA_PLATFORM/android.jar"
if [ ! -f "$android_jar" ]; then
	printf '%s is required to compile the biometric bridge.\n' "$android_jar" >&2
	exit 1
fi
javac="$JAVA_HOME/bin/javac"
if [ ! -x "$javac" ]; then
	printf 'javac is required to compile the biometric bridge: %s\n' "$javac" >&2
	exit 1
fi
d8="$(find "$ANDROID_SDK_ROOT/build-tools" -mindepth 2 -maxdepth 2 -type f -name d8 2>/dev/null | sort | tail -1)"
if [ -z "$d8" ] || [ ! -x "$d8" ]; then
	printf 'd8 is required to dex the biometric bridge.\n' >&2
	exit 1
fi
for required_command in zip openssl; do
	if ! command -v "$required_command" >/dev/null 2>&1; then
		printf '%s is required to add the biometric bridge and re-sign the APK.\n' \
			"$required_command" >&2
		exit 1
	fi
done
if ! command -v strings >/dev/null 2>&1; then
	printf 'strings is required; refusing to publish an APK with unverified build paths.\n' >&2
	exit 1
fi

step() { printf '\n==> %s\n' "$1"; }

# Checks an `apksigner lineage --print-certs` report: exactly the legacy and
# then the release certificate, and the legacy signer may only hand over the
# installed data. Above all it must not have rollback, which would let an APK
# signed by the public legacy key alone replace a rotated install again.
readonly LEGACY_SIGNER_CAPABILITIES="Has installed data capability: true
Has shared UID capability    : false
Has permission capability    : false
Has rollback capability      : false
Has auth capability          : false"
verify_lineage_report() {
	local report="$1" origin="$2" legacy_capabilities
	if [ "$(grep -c '^Signer #[0-9]* in lineage certificate SHA-256 digest: ' <<<"$report")" != "2" ] ||
		! grep -Fxq "Signer #1 in lineage certificate SHA-256 digest: $ANDROID_LEGACY_CERT_SHA256" <<<"$report" ||
		! grep -Fxq "Signer #2 in lineage certificate SHA-256 digest: $ANDROID_RELEASE_CERT_SHA256" <<<"$report"; then
		printf '%s: the lineage must be exactly legacy -> release:\n%s\n' \
			"$origin" "$report" >&2
		exit 1
	fi
	legacy_capabilities="$(awk '/^Signer #1 /{ s = 1; next } /^Signer #2 /{ s = 0 } s && /^Has /' <<<"$report")"
	if [ "$legacy_capabilities" != "$LEGACY_SIGNER_CAPABILITIES" ]; then
		printf '%s: the legacy signer must keep only installed data, got:\n%s\n' \
			"$origin" "$legacy_capabilities" >&2
		exit 1
	fi
}

step "Verifying the signing lineage"
verify_lineage_report \
	"$("$apksigner" lineage --in "$signing_lineage" --print-certs)" \
	"build/android/signing-lineage.bin"
printf 'Lineage %s -> %s; keystore %s, password from the %s.\n' \
	"${ANDROID_LEGACY_CERT_SHA256:0:12}" "${ANDROID_RELEASE_CERT_SHA256:0:12}" \
	"$release_keystore" "$keystore_password_source"

step "Selecting the module Go toolchain"
resolved_go_version="$(
	cd "$repository_root"
	go env GOVERSION
)"
printf 'Using %s (module minimum: Go 1.26.5).\n' "$resolved_go_version"

if [ "$skip_tests" -eq 0 ]; then
	step "Running targeted lifecycle and architecture tests"
	(
		cd "$repository_root"
		go test -count=1 ./internal/ui ./cmd/password-manager/internal/bootstrap
		go test -count=1 ./tests
	)
else
	step "Skipping tests (--skip-tests)"
fi

step "Installing the pinned Fyne packaging CLI"
mkdir -p "$tools_directory"
(
	cd "$repository_root"
	GOBIN="$tools_directory" go install "fyne.io/tools/cmd/fyne@$FYNE_TOOLS_VERSION"
)
fyne_go_version="$(go version -m "$tools_directory/fyne" | awk 'NR == 1 { print $NF }')"
fyne_signing_source="$(
	cd "$repository_root"
	go env GOMODCACHE
)/fyne.io/tools@$FYNE_TOOLS_VERSION/cmd/fyne/internal/mobile/build_androidapp.go"
if [ ! -f "$fyne_signing_source" ]; then
	printf 'Fyne source with the gomobile debug key is unavailable: %s\n' \
		"$fyne_signing_source" >&2
	exit 1
fi
if [ "$fyne_go_version" != "$resolved_go_version" ]; then
	printf 'Fyne CLI was built by %s, expected %s.\n' \
		"$fyne_go_version" "$resolved_go_version" >&2
	exit 1
fi

step "Preparing isolated source and output staging"
mkdir -p "$distribution_directory"
lock_directory="$distribution_directory/.android-package.lock"
if ! mkdir "$lock_directory" 2>/dev/null; then
	printf 'Another Android packaging process holds %s.\n' "$lock_directory" >&2
	exit 1
fi
source_stage=""
staged_artifact=""
aligned_artifact=""
elf_verify_directory=""
path_scan_file=""
bridge_stage=""
signing_stage=""
cleanup_packaging() {
	status=$?
	trap - EXIT INT TERM
	set +e
	if [ -n "$staged_artifact" ]; then
		rm -f "$staged_artifact"
	fi
	if [ -n "$aligned_artifact" ]; then
		rm -f "$aligned_artifact"
	fi
	if [ -n "$elf_verify_directory" ] && [ -d "$elf_verify_directory" ]; then
		rm -r "$elf_verify_directory"
	fi
	if [ -n "$path_scan_file" ]; then
		rm -f "$path_scan_file"
	fi
	if [ -n "$source_stage" ] && [ -d "$source_stage" ]; then
		rm -r "$source_stage"
	fi
	if [ -n "$bridge_stage" ] && [ -d "$bridge_stage" ]; then
		rm -r "$bridge_stage"
	fi
	if [ -n "$signing_stage" ] && [ -d "$signing_stage" ]; then
		rm -r "$signing_stage"
	fi
	rmdir "$lock_directory"
	exit "$status"
}
trap cleanup_packaging EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

root_metadata_digest="$(shasum -a 256 "$repository_root/FyneApp.toml")"
manifest_digest="$(shasum -a 256 "$manifest")"
main_metadata_digest="$(shasum -a 256 "$main_metadata")"
source_stage="$(mktemp -d "${TMPDIR:-/tmp}/password-manager-android-source.XXXXXX")"
staged_artifact="$(mktemp "$distribution_directory/.PasswordManager-$version-android-arm64.apk.XXXXXX")"
aligned_artifact="$(mktemp "$distribution_directory/.PasswordManager-$version-android-arm64-aligned.apk.XXXXXX")"

cp -p "$repository_root/go.mod" "$repository_root/go.sum" "$source_stage/"
cp -Rp \
	"$repository_root/cmd" \
	"$repository_root/internal" \
	"$repository_root/assets" \
	"$source_stage/"

staged_main="$source_stage/cmd/password-manager"
packaged_apk="$staged_main/Password_manager.apk"

step "Packaging the Android arm64 APK"
(
	cd "$staged_main"
	# Android devices using 16 KiB memory pages require both ZIP alignment and
	# PT_LOAD alignment in every native library. The pinned Fyne/gomobile path
	# otherwise asks the NDK linker for its 4 KiB default. Fyne's mobile builder
	# merges its target environment with os.Environ before invoking `go build`,
	# so GOFLAGS and CGO_LDFLAGS are the supported propagation points here.
	# Append -trimpath so any existing caller flags are preserved and a caller's
	# earlier -trimpath=false cannot disable the published-artifact guarantee.
	packaging_goflags="${GOFLAGS:-}"
	packaging_goflags="${packaging_goflags:+$packaging_goflags }-trimpath"
	GOFLAGS="$packaging_goflags" \
	CGO_LDFLAGS="-Wl,-z,max-page-size=$ANDROID_ELF_PAGE_SIZE" \
		"$tools_directory/fyne" package \
		--target android/arm64 \
		--name "$APP_NAME" \
		--app-id "$APP_ID" \
		--app-version "$version" \
		--app-build "$version_code" \
		--icon "$source_stage/assets/Icon.png"
)

if [ ! -f "$packaged_apk" ]; then
	printf 'Fyne did not produce the expected APK: %s\n' "$packaged_apk" >&2
	exit 1
fi
if [ "$(shasum -a 256 "$repository_root/FyneApp.toml")" != "$root_metadata_digest" ] ||
	[ "$(shasum -a 256 "$manifest")" != "$manifest_digest" ] ||
	[ "$(shasum -a 256 "$main_metadata")" != "$main_metadata_digest" ]; then
	printf 'Fyne packaging unexpectedly mutated source metadata.\n' >&2
	exit 1
fi
cp -p "$packaged_apk" "$staged_artifact"

step "Compiling the biometric bridge into classes2.dex"
bridge_stage="$(mktemp -d "${TMPDIR:-/tmp}/password-manager-android-bridge.XXXXXX")"
mkdir -p "$bridge_stage/classes" "$bridge_stage/dex"
bridge_sources=()
while IFS= read -r -d '' bridge_source; do
	bridge_sources+=("$bridge_source")
done < <(find "$bridge_source_directory" -type f -name '*.java' -print0)
if [ "${#bridge_sources[@]}" -eq 0 ]; then
	printf 'no biometric bridge sources under %s\n' "$bridge_source_directory" >&2
	exit 1
fi
# Java 8 bytecode against android.jar: d8 needs nothing newer, and the bridge
# uses no Java library beyond what Android itself provides.
"$javac" -source 8 -target 8 -encoding UTF-8 -g:none \
	-Xlint:all -Xlint:-options -Werror \
	-bootclasspath "$android_jar" \
	-d "$bridge_stage/classes" \
	"${bridge_sources[@]}"
bridge_classes=()
while IFS= read -r -d '' bridge_class; do
	bridge_classes+=("$bridge_class")
done < <(find "$bridge_stage/classes" -type f -name '*.class' -print0)
"$d8" --release --min-api 21 --lib "$android_jar" \
	--output "$bridge_stage/dex" "${bridge_classes[@]}"
if [ ! -s "$bridge_stage/dex/classes.dex" ] ||
	[ "$(find "$bridge_stage/dex" -type f | wc -l | tr -d ' ')" != "1" ]; then
	printf 'd8 did not produce exactly one dex file for the biometric bridge.\n' >&2
	exit 1
fi
mv "$bridge_stage/dex/classes.dex" "$bridge_stage/dex/classes2.dex"

step "Adding the biometric bridge to the APK"
fyne_entries="$(unzip -Z1 "$staged_artifact")"
if ! grep -qx 'classes.dex' <<<"$fyne_entries"; then
	printf 'Fyne APK has no classes.dex.\n' >&2
	exit 1
fi
if grep -Eqx 'classes[0-9]+\.dex' <<<"$fyne_entries"; then
	printf 'Fyne APK already has a secondary dex; refusing to overwrite it.\n' >&2
	exit 1
fi
fyne_signature="$(grep -Ex 'META-INF/[^/]+\.RSA' <<<"$fyne_entries" || true)"
if [ "$(grep -c . <<<"$fyne_signature")" != "1" ]; then
	printf 'Fyne APK must carry exactly one v1 RSA signature, got: %s\n' \
		"${fyne_signature:-none}" >&2
	exit 1
fi
signing_stage="$(mktemp -d "${TMPDIR:-/tmp}/password-manager-android-signing.XXXXXX")"
unzip -p "$staged_artifact" "$fyne_signature" > "$signing_stage/fyne-signature.p7b"
openssl pkcs7 -inform DER -in "$signing_stage/fyne-signature.p7b" \
	-print_certs -out "$signing_stage/certificate.pem"
openssl x509 -in "$signing_stage/certificate.pem" -outform DER \
	-out "$signing_stage/certificate.der"
# The legacy key still signs v1 and v2, the only schemes Android 5-8.1 read,
# and heads the lineage, so it has to be exactly the pinned one.
certificate_digest="$(shasum -a 256 "$signing_stage/certificate.der" | awk '{ print $1 }')"
if [ "$certificate_digest" != "$ANDROID_LEGACY_CERT_SHA256" ]; then
	printf 'Fyne signed with certificate %s, expected the legacy %s that heads the lineage.\n' \
		"$certificate_digest" "$ANDROID_LEGACY_CERT_SHA256" >&2
	exit 1
fi
awk '/-----BEGIN RSA PRIVATE KEY-----/,/-----END RSA PRIVATE KEY-----/' \
	"$fyne_signing_source" > "$signing_stage/key.pem"
openssl pkcs8 -topk8 -nocrypt -inform PEM -in "$signing_stage/key.pem" \
	-outform DER -out "$signing_stage/key.pk8"
key_public="$(openssl pkey -in "$signing_stage/key.pem" -pubout -outform DER | shasum -a 256)"
certificate_public="$(
	openssl x509 -in "$signing_stage/certificate.pem" -noout -pubkey |
		openssl pkey -pubin -outform DER | shasum -a 256
)"
if [ "$key_public" != "$certificate_public" ]; then
	printf 'The gomobile debug key in Fyne %s does not match the certificate it signed with.\n' \
		"$FYNE_TOOLS_VERSION" >&2
	exit 1
fi
# The v1 signature covers every entry, so it goes before the new dex comes in;
# apksigner writes a fresh one over the final contents.
zip -q -d "$staged_artifact" 'META-INF/*'
(
	cd "$bridge_stage/dex"
	zip -q -X -D "$staged_artifact" classes2.dex
)

step "Aligning APK for Android 16 KiB page-size compatibility"
"$zipalign" -f -P 16 4 "$staged_artifact" "$aligned_artifact"
if [ ! -s "$aligned_artifact" ]; then
	printf 'zipalign did not produce a non-empty APK.\n' >&2
	exit 1
fi
mv -f "$aligned_artifact" "$staged_artifact"
aligned_artifact=""
"$zipalign" -c -P 16 4 "$staged_artifact"

step "Verifying 16 KiB native-library load alignment"
elf_verify_directory="$(mktemp -d "${TMPDIR:-/tmp}/password-manager-android-elf.XXXXXX")"
archive_entries="$(unzip -Z1 "$staged_artifact")"
local_path_pattern='(^|[^[:alnum:]:])(/private)?/(Users|home|var/folders)/'
if grep -Eq "(^/|(^|/)\.\.(/|$)|$local_path_pattern)" <<<"$archive_entries" ||
	grep -F "$source_stage" <<<"$archive_entries" >/dev/null; then
	printf 'APK contains a forbidden absolute or traversal entry path.\n' >&2
	exit 1
fi
unzip -q "$staged_artifact" -d "$elf_verify_directory"
native_library_count=0
while IFS= read -r native_library; do
	native_library_count=$((native_library_count + 1))
	program_headers="$("$llvm_readelf" --program-headers --wide "$native_library")"
	load_alignments="$(awk '$1 == "LOAD" { print $NF }' <<<"$program_headers")"
	if [ -z "$load_alignments" ]; then
		printf 'native library has no verifiable PT_LOAD segments: %s\n' \
			"${native_library#"$elf_verify_directory"/}" >&2
		exit 1
	fi
	while IFS= read -r load_alignment; do
		if [ "$((load_alignment))" -lt "$ANDROID_ELF_PAGE_SIZE" ]; then
			printf 'native library PT_LOAD alignment %s is below 0x4000: %s\n' \
				"$load_alignment" \
				"${native_library#"$elf_verify_directory"/}" >&2
			exit 1
		fi
	done <<<"$load_alignments"
	printf 'Verified ELF alignment: %s\n' \
		"${native_library#"$elf_verify_directory"/}"
done < <(find "$elf_verify_directory/lib" -type f -name '*.so' -print)
if [ "$native_library_count" -eq 0 ]; then
	printf 'APK contains no native libraries to verify.\n' >&2
	exit 1
fi

step "Verifying packaged files contain no local build paths"
path_scan_file="$(mktemp "${TMPDIR:-/tmp}/password-manager-android-path-scan.XXXXXX")"
packaged_file_count=0
while IFS= read -r -d '' packaged_file; do
	packaged_file_count=$((packaged_file_count + 1))
	LC_ALL=C strings -a "$packaged_file" > "$path_scan_file"
	# A Windows example such as C:/Users/name is not a leaked Unix build path;
	# reject only absolute Unix roots (including macOS /private/var/folders).
	if grep -Eq "$local_path_pattern" "$path_scan_file" >/dev/null ||
		grep -F "$source_stage" "$path_scan_file" >/dev/null; then
		printf 'packaged file contains a forbidden local build path: %s\n' \
			"${packaged_file#"$elf_verify_directory"/}" >&2
		exit 1
	fi
done < <(find "$elf_verify_directory" -type f -print0)
if [ "$packaged_file_count" -eq 0 ]; then
	printf 'APK contains no files to scan for local build paths.\n' >&2
	exit 1
fi
rm -f "$path_scan_file"
path_scan_file=""
printf 'Verified local build paths are absent from %d packaged files.\n' \
	"$packaged_file_count"
rm -r "$elf_verify_directory"
elf_verify_directory=""

step "Signing with the release key and the rotation lineage"
# Signing after zipalign keeps the v2/v3 signature valid; --alignment-preserved
# keeps the 16 KiB native-library alignment verified above. The first signer is
# the oldest in the lineage: apksigner uses it for v1 and v2. The release key
# signs v3 from API 28, carrying the lineage as its proof of rotation.
sign_apk() {
	"$apksigner" sign \
		--lineage "$signing_lineage" \
		--rotation-min-sdk-version "$ANDROID_ROTATION_MIN_SDK" \
		--debuggable-apk-permitted false \
		--alignment-preserved \
		--v1-signing-enabled true \
		--v2-signing-enabled true \
		--v3-signing-enabled true \
		--v4-signing-enabled false \
		--key "$signing_stage/key.pk8" \
		--cert "$signing_stage/certificate.pem" \
		--next-signer \
		--ks "$release_keystore" \
		--ks-key-alias "$ANDROID_RELEASE_KEY_ALIAS" \
		"$@" \
		"$staged_artifact"
}
if [ "$keystore_password_source" = "keychain" ]; then
	# The password goes from the Keychain to apksigner over a pipe: never into
	# argv, the environment or a file.
	security find-generic-password -s "$ANDROID_KEYCHAIN_SERVICE" -w |
		sign_apk --ks-pass stdin
else
	sign_apk
fi
rm -r "$signing_stage"
signing_stage=""
"$zipalign" -c -P 16 4 "$staged_artifact"

step "Verifying signature"
signature_report="$("$apksigner" verify --verbose --print-certs "$staged_artifact")"
printf '%s\n' "$signature_report"
for required_signature_text in \
	'Verified using v1 scheme (JAR signing): true' \
	'Verified using v2 scheme (APK Signature Scheme v2): true' \
	'Verified using v3 scheme (APK Signature Scheme v3): true' \
	'Number of signers: 1' \
	"V3.0 Signer: certificate SHA-256 digest: $ANDROID_RELEASE_CERT_SHA256"; do
	if ! grep -Fxq "$required_signature_text" <<<"$signature_report"; then
		printf 'APK signature report lacks: %s\n' "$required_signature_text" >&2
		exit 1
	fi
done
# A v3.1 block would mean the release key applies only from Android 13.
if grep -Fq 'V3.1 Signer' <<<"$signature_report"; then
	printf 'APK targets its rotated key at a later Android than API %s.\n' \
		"$ANDROID_ROTATION_MIN_SDK" >&2
	exit 1
fi
legacy_signature_report="$(
	"$apksigner" verify --print-certs --max-sdk-version "$((ANDROID_ROTATION_MIN_SDK - 1))" \
		"$staged_artifact"
)"
if ! grep -Fxq "V2 Signer: certificate SHA-256 digest: $ANDROID_LEGACY_CERT_SHA256" \
	<<<"$legacy_signature_report"; then
	printf 'Android 5-8.1 would not see the legacy signer they already trust:\n%s\n' \
		"$legacy_signature_report" >&2
	exit 1
fi
verify_lineage_report \
	"$("$apksigner" lineage --in "$staged_artifact" --print-certs)" \
	"signed APK"

step "Verifying the biometric bridge is packaged"
if ! unzip -Z1 "$staged_artifact" | grep -qx 'classes2.dex'; then
	printf 'APK has no classes2.dex with the biometric bridge.\n' >&2
	exit 1
fi
if ! unzip -p "$staged_artifact" classes2.dex | LC_ALL=C strings -a |
	grep -Fq "$BRIDGE_CLASS_DESCRIPTOR"; then
	printf 'classes2.dex does not define %s\n' "$BRIDGE_CLASS_DESCRIPTOR" >&2
	exit 1
fi

step "Verifying packaged manifest and permissions"
if [ -n "$aapt" ]; then
	manifest_report="$("$aapt" dump xmltree "$staged_artifact" AndroidManifest.xml)"
	permission_report="$("$aapt" dump permissions "$staged_artifact")"
	badging_report="$("$aapt" dump badging "$staged_artifact")"
	if ! grep -Fq "versionCode='$version_code' versionName='$version'" <<<"$badging_report"; then
		printf 'packaged APK does not carry versionCode %s and versionName %s.\n' \
			"$version_code" "$version" >&2
		exit 1
	fi
else
	manifest_report="$("$apkanalyzer" manifest print "$staged_artifact")"
	permission_report="$("$apkanalyzer" manifest permissions "$staged_artifact")"
fi

for required_packaged_text in \
	com.syntrope.passwordmanager \
	org.golang.app.GoNativeActivity \
	android.app.lib_name \
	Password_manager; do
	if ! grep -Fq "$required_packaged_text" <<<"$manifest_report"; then
		printf 'packaged manifest is missing required metadata: %s\n' \
			"$required_packaged_text" >&2
		exit 1
	fi
done
if ! grep -Eq 'android:allowBackup.*(false|0x0)' <<<"$manifest_report"; then
	printf 'packaged manifest does not disable allowBackup.\n' >&2
	exit 1
fi
if ! grep -Eq 'android:debuggable.*(false|\)0x0$)' <<<"$manifest_report" ||
	grep -Eq 'android:debuggable.*(true|0xffffffff)' <<<"$manifest_report" ||
	grep -Fq 'application-debuggable' <<<"${badging_report:-}"; then
	printf 'packaged APK must not be debuggable.\n' >&2
	exit 1
fi
if ! grep -Eq 'android:fullBackupContent.*(false|0x0)' <<<"$manifest_report"; then
	printf 'packaged manifest does not disable fullBackupContent.\n' >&2
	exit 1
fi
if ! grep -Eq 'android:icon.*(@|0x7f)' <<<"$manifest_report"; then
	printf 'packaged manifest has no adaptive launcher icon.\n' >&2
	exit 1
fi
if ! grep -Eq 'android:roundIcon.*(@|0x7f)' <<<"$manifest_report"; then
	printf 'packaged manifest has no adaptive round launcher icon.\n' >&2
	exit 1
fi
printf '%s\n' "$permission_report"
for forbidden in \
	android.permission.INTERNET \
	android.permission.READ_EXTERNAL_STORAGE \
	android.permission.WRITE_EXTERNAL_STORAGE \
	android.permission.RECORD_AUDIO; do
	if grep -Fq "$forbidden" <<<"$permission_report"; then
		printf 'forbidden Android permission found: %s\n' "$forbidden" >&2
		exit 1
	fi
done
packaged_permissions="$(
	grep -Eo '[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*\.permission\.[A-Za-z0-9_]+' <<<"$permission_report" |
		sort -u
)"
if [ "$packaged_permissions" != "$ALLOWED_ANDROID_PERMISSIONS" ]; then
	printf 'packaged APK must hold exactly %s, got: %s\n' \
		"$ALLOWED_ANDROID_PERMISSIONS" "${packaged_permissions:-nothing}" >&2
	exit 1
fi

step "Publishing verified APK atomically"
mv -f "$staged_artifact" "$artifact"
staged_artifact=""

step "Result"
shasum -a 256 "$artifact"
printf '\nPackage: %s\n' "$artifact"
