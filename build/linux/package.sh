#!/usr/bin/env bash
#
# Builds the distributable Linux package for Password manager.
#
# Output: dist/PasswordManager-<version>-linux-<arch>.tar.gz containing the
# executable, a .desktop entry, the icon, LICENSE, and NOTICE, laid out so it
# can be extracted straight into ~/.local or /usr/local.
#
# Fyne's desktop driver uses CGO, so this must run on Linux with a C toolchain
# and the ALSA, OpenGL, X11 and Wayland development headers:
#
#   sudo apt-get install gcc libasound2-dev libgl1-mesa-dev xorg-dev \
#     libwayland-dev libxkbcommon-dev
#
# Usage: build/linux/package.sh [--skip-tests]

set -euo pipefail

readonly APP_NAME="Password manager"
readonly BINARY_NAME="password-manager"
readonly APP_ID="com.syntrope.passwordmanager"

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

if [ "$(uname -s)" != "Linux" ]; then
  printf 'This packaging script must run on Linux.\n' >&2
  exit 1
fi

version="$(tr -d '[:space:]' < VERSION)"
if [ -z "$version" ]; then
  printf 'VERSION file is empty.\n' >&2
  exit 1
fi

architecture="$(go env GOARCH)"
distribution_directory="$repository_root/dist"
staging_root="$distribution_directory/stage"
payload="$staging_root/PasswordManager-$version-linux-$architecture"
archive="$distribution_directory/PasswordManager-$version-linux-$architecture.tar.gz"

step() { printf '\n==> %s\n' "$1"; }

if [ "$skip_tests" -eq 0 ]; then
  step "Running tests and vet"
  go test -count=1 ./...
  go vet ./...
else
  step "Skipping tests (--skip-tests)"
fi

step "Preparing the dist/ directory"
# Remove only this platform's outputs, leaving other platforms' artifacts.
rm -rf "$staging_root" "$archive"
mkdir -p "$payload/bin" "$payload/share/applications" \
  "$payload/share/icons/hicolor/512x512/apps"

step "Generating the icon"
# The tracked assets use the same parameters as `make icon` and the macOS and
# Windows scripts, so packaging on any platform leaves them unchanged. The
# 512 px desktop icon goes straight into the payload.
go run ./build/icongen \
  --source "$repository_root/logo-app.png" \
  --output assets/Icon.png --size 1024 \
  --ui-mark internal/ui/logo_mark.png \
  --ui-mark-source assets/logo-mark-transparent.png
go run ./build/icongen \
  --source "$repository_root/logo-app.png" \
  --output "$payload/share/icons/hicolor/512x512/apps/$APP_ID.png" --size 512

step "Building the executable"
commit="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
if ! git diff --quiet HEAD 2>/dev/null; then
  commit="$commit-dirty"
fi
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
stamp="passwordmanager/internal/buildinfo"

# migrated_fynedo mirrors [Migrations] fyneDo in FyneApp.toml. A release build
# skips the runtime metadata fallback, so without the tag the packaged binary
# logs a fyne.Do threading warning on every launch.
CGO_ENABLED=1 go build \
  -tags release,migrated_fynedo \
  -trimpath \
  -ldflags "-s -w -X $stamp.version=$version -X $stamp.commit=$commit -X $stamp.buildDate=$build_date" \
  -o "$payload/bin/$BINARY_NAME" \
  ./cmd/password-manager

step "Adding the desktop entry"
cat > "$payload/share/applications/$APP_ID.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=$APP_NAME
GenericName=Password Manager
Comment=Local-first encrypted password manager
Exec=$BINARY_NAME
Icon=$APP_ID
Terminal=false
Categories=Utility;Security;
Keywords=password;vault;credentials;security;
StartupWMClass=$BINARY_NAME
DESKTOP
desktop-file-validate \
  "$payload/share/applications/$APP_ID.desktop" 2>/dev/null \
  || printf 'desktop-file-validate not installed; skipping validation\n'

cp LICENSE NOTICE README.md "$payload/"

cat > "$payload/INSTALL.txt" <<INSTALL
Password manager $version

Install for the current user:

    mkdir -p ~/.local
    cp -r bin share ~/.local/
    update-desktop-database ~/.local/share/applications 2>/dev/null || true

Ensure ~/.local/bin is on your PATH, then launch "Password manager" from your
application menu or run: $BINARY_NAME

Install system-wide instead:

    sudo cp -r bin share /usr/local/

Uninstall by removing the copied files. Your vault is stored separately, under
your XDG config directory, and is not removed by uninstalling.
INSTALL

step "Building the archive"
tar -czf "$archive" -C "$staging_root" \
  "PasswordManager-$version-linux-$architecture"
rm -rf "$staging_root"

step "Result"
"$payload/bin/$BINARY_NAME" --version 2>/dev/null \
  || printf 'version check skipped\n'
sha256sum "$archive"
printf '\nPackage: %s\n' "$archive"
printf 'Extract it and follow INSTALL.txt.\n'
