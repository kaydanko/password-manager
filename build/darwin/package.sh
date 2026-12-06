#!/usr/bin/env bash
#
# Builds the distributable macOS installer for Password manager.
#
# Output: dist/PasswordManager-<version>-macOS.dmg containing "Password manager.app"
# and an /Applications drop target.
#
# The bundle is a universal (arm64 + x86_64) binary, ad-hoc code signed. It is
# NOT signed with an Apple Developer ID and NOT notarized, so a copy that
# carries a download quarantine flag needs the caveat described in
# docs/HOW_TO.md. A locally built DMG is not quarantined and opens normally.
#
# Usage: build/darwin/package.sh [--skip-tests]

set -euo pipefail

readonly FYNE_TOOLS_VERSION="v1.7.2"
readonly APP_NAME="Password manager"
readonly VOLUME_NAME="Password manager"

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repository_root"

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

if [ "$(uname -s)" != "Darwin" ]; then
  printf 'This packaging script must run on macOS.\n' >&2
  exit 1
fi

version="$(tr -d '[:space:]' < VERSION)"
if [ -z "$version" ]; then
  printf 'VERSION file is empty.\n' >&2
  exit 1
fi

tools_directory="$repository_root/.tools"
distribution_directory="$repository_root/dist"
staging_directory="$distribution_directory/stage"
app_bundle="$distribution_directory/$APP_NAME.app"
dmg_path="$distribution_directory/PasswordManager-$version-macOS.dmg"

step() { printf '\n==> %s\n' "$1"; }

if [ "$skip_tests" -eq 0 ]; then
  step "Running tests and vet"
  go test -count=1 ./...
  go vet ./...
else
  step "Skipping tests (--skip-tests)"
fi

step "Preparing the dist/ directory"
# Remove only this platform's outputs. Wiping the whole directory would
# destroy artifacts another platform's script just produced.
rm -rf "$staging_directory" "$app_bundle" "$dmg_path"
mkdir -p "$staging_directory"

step "Generating application and interface icons"
go run ./build/icongen \
  --source "$repository_root/logo-app.png" \
  --output assets/Icon.png --size 1024 --ico assets/app.ico \
  --ui-mark internal/ui/logo_mark.png \
  --ui-mark-source assets/logo-mark-transparent.png

step "Building universal (arm64 + x86_64) executable"
arm_binary="$staging_directory/password-manager-arm64"
intel_binary="$staging_directory/password-manager-amd64"
universal_binary="$staging_directory/password-manager"

# These are the tags `fyne build` applies itself, and they must be set here
# because we hand `fyne package` a prebuilt universal binary:
#   release         - what `fyne package --release` compiles in.
#   migrated_fynedo - derived from [Migrations] fyneDo in FyneApp.toml. A
#                     release build skips the runtime FyneApp.toml fallback, so
#                     without this tag the packaged app logs "has not been
#                     migrated to the fyne.Do threading model" at every launch.
# -trimpath keeps build paths out of the shipped binary; -s -w drop symbols.
commit="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
if ! git diff --quiet HEAD 2>/dev/null; then
  commit="$commit-dirty"
fi
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
stamp="passwordmanager/internal/buildinfo"
build_flags=(
  -tags release,migrated_fynedo
  -trimpath
  -ldflags "-s -w -X $stamp.version=$version -X $stamp.commit=$commit -X $stamp.buildDate=$build_date"
)
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 \
  go build "${build_flags[@]}" -o "$arm_binary" ./cmd/password-manager
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 \
  go build "${build_flags[@]}" -o "$intel_binary" ./cmd/password-manager
lipo -create -output "$universal_binary" "$arm_binary" "$intel_binary"
rm -f "$arm_binary" "$intel_binary"
lipo -info "$universal_binary"

step "Installing the pinned Fyne packaging CLI"
GOBIN="$tools_directory" go install "fyne.io/tools/cmd/fyne@$FYNE_TOOLS_VERSION"

step "Packaging the .app bundle"
# `fyne package` rewrites FyneApp.toml to bump the build number. Restore the
# tracked file afterwards so packaging leaves no working-tree diff and repeat
# runs stay reproducible.
metadata_backup="$distribution_directory/FyneApp.toml.orig"
cp FyneApp.toml "$metadata_backup"
restore_metadata() { cp "$metadata_backup" "$repository_root/FyneApp.toml"; }
trap restore_metadata EXIT

# `fyne package` writes the bundle into the current working directory, not
# beside the executable it was handed.
"$tools_directory/fyne" package \
  --target darwin \
  --executable "$universal_binary" \
  --name "$APP_NAME" \
  --app-version "$version" \
  --icon "$repository_root/assets/Icon.png"

restore_metadata
trap - EXIT
rm -f "$metadata_backup"
mv "$repository_root/$APP_NAME.app" "$app_bundle"
rm -f "$universal_binary"

step "Correcting bundle metadata"
information_plist="$app_bundle/Contents/Info.plist"
# fyne emits an empty "public.app-category." value, which is not a valid UTI.
plutil -replace LSApplicationCategoryType -string \
  "public.app-category.utilities" "$information_plist"
# The universal binary requires Big Sur or newer, not the 10.11 fyne defaults.
plutil -replace LSMinimumSystemVersion -string "11.0" "$information_plist"
# The vault is a local file store; the app never needs the network.
plutil -replace NSHumanReadableCopyright -string \
  "Password manager is local-first software. It has no account and no network sync." \
  "$information_plist"
plutil -lint "$information_plist"

# The bundle arrives carrying only the Go linker's ad-hoc stub, which leaves
# Info.plist unbound and resources unsealed. Re-sign the whole bundle so the
# identifier, plist, and icon are actually covered by the signature.
#
# Identity selection, strongest first. Override with SIGNING_IDENTITY.
if [ -z "${SIGNING_IDENTITY:-}" ]; then
  SIGNING_IDENTITY="$(
    security find-identity -v -p codesigning 2>/dev/null |
      sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' | head -1
  )"
fi
if [ -z "${SIGNING_IDENTITY:-}" ]; then
  SIGNING_IDENTITY="$(
    security find-identity -v -p codesigning 2>/dev/null |
      sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p' | head -1
  )"
fi

codesign --remove-signature "$app_bundle" 2>/dev/null || true

case "${SIGNING_IDENTITY:-}" in
  "Developer ID Application:"*)
    # Only a Developer ID, backed by a provisioning profile, may carry
    # keychain-access-groups. This is the tier that unlocks hardware-enforced
    # Touch ID. See docs/adr/0013-biometric-unlock.md.
    step "Code signing with Developer ID (Touch ID: hardware-enforced)"
    codesign \
      --force --deep \
      --sign "$SIGNING_IDENTITY" \
      --identifier "com.syntrope.passwordmanager" \
      --entitlements "$repository_root/build/darwin/entitlements.plist" \
      --options runtime --timestamp \
      "$app_bundle"
    ;;
  "")
    step "Ad-hoc code signing (no Apple identity found)"
    codesign \
      --force --deep --sign - \
      --identifier "com.syntrope.passwordmanager" \
      --options runtime --timestamp=none \
      "$app_bundle"
    ;;
  *)
    # An Apple Development certificate is a real Apple-chained identity and is
    # a genuine improvement over ad-hoc: the signature is stable across
    # rebuilds, so keychain ACLs keep matching and macOS stops re-prompting.
    #
    # Entitlements are deliberately NOT applied here. keychain-access-groups
    # must be authorised by an embedded provisioning profile, which a free
    # Apple account does not issue for macOS. Signing with the entitlement but
    # without the profile does not merely fail — the system SIGKILLs the app at
    # launch. Verified, not assumed.
    step "Code signing with $SIGNING_IDENTITY"
    printf '    Touch ID stays application-enforced: hardware enforcement\n'
    printf '    needs a Developer ID and a provisioning profile.\n'
    codesign \
      --force --deep \
      --sign "$SIGNING_IDENTITY" \
      --identifier "com.syntrope.passwordmanager" \
      --options runtime --timestamp \
      "$app_bundle"
    ;;
esac

step "Verifying the signature"
codesign --verify --deep --strict --verbose=2 "$app_bundle"
codesign -dv --verbose=2 "$app_bundle" 2>&1 | grep -E \
  "Identifier|Format|Signature|Sealed"

step "Building the volume icon"
# fyne already produced an .icns inside the bundle; reuse it rather than
# converting the PNG a second time and risking a different result.
volume_icns="$app_bundle/Contents/Resources/icon.icns"
if [ ! -f "$volume_icns" ]; then
  printf 'bundle icon missing at %s\n' "$volume_icns" >&2
  exit 1
fi

step "Building the disk image"
ln -s /Applications "$staging_directory/Applications"
cp -R "$app_bundle" "$staging_directory/$APP_NAME.app"

# A volume icon is a file named .VolumeIcon.icns at the root of the image,
# plus the volume's custom-icon flag. The flag can only be set on a writable
# image, so build read-write first and compress afterwards.
cp "$volume_icns" "$staging_directory/.VolumeIcon.icns"

writable_dmg="$distribution_directory/rw.dmg"
hdiutil create \
  -volname "$VOLUME_NAME" \
  -srcfolder "$staging_directory" \
  -ov \
  -format UDRW \
  -quiet \
  "$writable_dmg"

mount_point="$(mktemp -d)"
hdiutil attach "$writable_dmg" \
  -nobrowse -noverify -noautoopen -quiet -mountpoint "$mount_point"
SetFile -a C "$mount_point"
hdiutil detach "$mount_point" -quiet
rmdir "$mount_point" 2>/dev/null || true

rm -f "$dmg_path"
hdiutil convert "$writable_dmg" -format UDZO -quiet -o "$dmg_path"
rm -f "$writable_dmg"
rm -rf "$staging_directory"

step "Applying the icon to the .dmg file itself"
# Without this the disk image shows Finder's generic white disk icon. The
# icon travels as a resource fork on the file, which is why this needs the
# classic Rez/SetFile tools rather than an extended attribute.
icon_resource="$distribution_directory/icon.rsrc"
cp "$volume_icns" "$distribution_directory/dmg-icon.icns"
sips -i "$distribution_directory/dmg-icon.icns" >/dev/null
DeRez -only icns "$distribution_directory/dmg-icon.icns" > "$icon_resource"
Rez -append "$icon_resource" -o "$dmg_path"
SetFile -a C "$dmg_path"
rm -f "$icon_resource" "$distribution_directory/dmg-icon.icns"

step "Result"
"$app_bundle/Contents/MacOS/password-manager" --version
shasum -a 256 "$dmg_path"
printf '\nInstaller: %s\n' "$dmg_path"
printf 'App bundle: %s\n' "$app_bundle"
printf '\nInstall by opening the DMG and dragging "%s" to Applications.\n' \
  "$APP_NAME"
