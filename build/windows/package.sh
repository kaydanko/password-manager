#!/usr/bin/env bash
#
# Builds the distributable Windows package for Password manager.
#
# Output: dist/PasswordManager-<version>-windows-<arch>-setup.exe, an NSIS
# installer that installs per-user (no administrator prompt), creates Start
# Menu and desktop shortcuts, and registers an uninstaller.
#
# Requires makensis. It runs on Windows, and also on macOS and Linux, so the
# installer can be cross-built:
#   Windows: choco install nsis      macOS: brew install nsis
#   Debian:  sudo apt-get install nsis
#
# Fyne's desktop driver uses CGO, so this must run on Windows with a MinGW-w64
# (UCRT64) toolchain on PATH, under Git Bash or MSYS2.
#
# The executable is NOT signed with an Authenticode certificate, so SmartScreen
# will warn on first run. That limitation is the Windows counterpart of the
# macOS one recorded in docs/adr/0012-ad-hoc-signed-macos-installer.md.
#
# Usage: build/windows/package.sh [--skip-tests] [--keep-stage]
#
# --keep-stage leaves the unpacked payload, including the packaged
# password-manager.exe, in dist/stage so CI can inspect its resources.

set -euo pipefail

readonly BINARY_NAME="password-manager.exe"
readonly WINRES_VERSION="v0.3.3"

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repository_root"

skip_tests=0
keep_stage=0
for argument in "$@"; do
  case "$argument" in
    --skip-tests) skip_tests=1 ;;
    --keep-stage) keep_stage=1 ;;
    *)
      printf 'unknown argument: %s\n' "$argument" >&2
      exit 2
      ;;
  esac
done

# Native on Windows, or cross-compiled from macOS/Linux with mingw-w64.
# Fyne needs CGO, so a cross build requires the mingw toolchain on PATH:
#   macOS:  brew install mingw-w64
#   Debian: sudo apt-get install gcc-mingw-w64
cross_compiling=0
if [ "$(go env GOOS)" != "windows" ]; then
  if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    printf 'Cross-building for Windows needs mingw-w64.\n' >&2
    printf '  macOS:  brew install mingw-w64\n' >&2
    printf '  Debian: sudo apt-get install gcc-mingw-w64\n' >&2
    exit 1
  fi
  cross_compiling=1
  export GOOS=windows
  export GOARCH=amd64
  export CC=x86_64-w64-mingw32-gcc
  export CXX=x86_64-w64-mingw32-g++
fi

version="$(tr -d '[:space:]' < VERSION)"
if [ -z "$version" ]; then
  printf 'VERSION file is empty.\n' >&2
  exit 1
fi

architecture="$(go env GOARCH)"
tools_directory="$repository_root/.tools"
distribution_directory="$repository_root/dist"
staging_root="$distribution_directory/stage"
payload="$staging_root/PasswordManager-$version-windows-$architecture"
installer="$distribution_directory/PasswordManager-$version-windows-$architecture-setup.exe"
portable="$distribution_directory/PasswordManager-$version-windows-$architecture-portable.zip"

step() { printf '\n==> %s\n' "$1"; }

if [ "$skip_tests" -eq 0 ] && [ "$cross_compiling" -eq 0 ]; then
  step "Running tests and vet"
  go test -count=1 ./...
  go vet ./...
else
  # Cross builds cannot run the Windows test binaries on this host.
  step "Skipping tests"
fi

step "Preparing the dist/ directory"
# Remove only this platform's outputs, so a macOS or Linux artifact built
# moments earlier survives.
rm -rf "$staging_root" "$installer" "$portable"
mkdir -p "$payload"

step "Generating the icon"
# The generator is host tooling. When cross-compiling, GOOS/GOARCH are already
# exported for the app build, so they must be cleared here or `go run` produces
# a Windows binary and fails to execute it on this machine.
env -u GOOS -u GOARCH -u CC -u CXX \
  go run ./build/icongen \
  --source "$repository_root/logo-app.png" \
  --output assets/Icon.png --size 1024 \
  --ico assets/app.ico --png-set winres/icons \
  --windows-runtime-icon internal/ui/windows_app_icon.png \
  --ui-mark internal/ui/logo_mark.png \
  --ui-mark-source assets/logo-mark-transparent.png

step "Embedding Windows resources"
# Without this the executable has no icon in Explorer, the taskbar, or
# Alt-Tab, and no version metadata under Properties > Details. The .syso is
# named rsrc_windows_amd64.syso so the Go linker consumes it for this target
# only; macOS and Linux builds never see it.
env -u GOOS -u GOARCH -u CC -u CXX \
  GOBIN="$tools_directory" \
  go install "github.com/tc-hib/go-winres@$WINRES_VERSION"
resource_object="$repository_root/cmd/password-manager/rsrc_windows_amd64.syso"
rm -f "$resource_object"
"$tools_directory/go-winres" make \
  --arch amd64 \
  --out "$repository_root/cmd/password-manager/rsrc"
# The generated object is a build artifact, not source: drop it afterwards so
# a later macOS build cannot pick up a stale one.
trap 'rm -f "$resource_object"' EXIT

step "Building the executable"
commit="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
if ! git diff --quiet HEAD 2>/dev/null; then
  commit="$commit-dirty"
fi
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
stamp="passwordmanager/internal/buildinfo"

# -H=windowsgui suppresses the console window that would otherwise open behind
# the GUI. migrated_fynedo mirrors [Migrations] fyneDo in FyneApp.toml.
CGO_ENABLED=1 go build \
  -tags release,migrated_fynedo \
  -trimpath \
  -ldflags "-s -w -H=windowsgui -X $stamp.version=$version -X $stamp.commit=$commit -X $stamp.buildDate=$build_date" \
  -o "$payload/$BINARY_NAME" \
  ./cmd/password-manager

cp LICENSE NOTICE README.md "$payload/"
cp assets/app.ico "$payload/app.ico"

step "Packaging"
artifact=""
installer_built=0
if command -v makensis >/dev/null 2>&1; then
  # Tolerate a broken toolchain, not just a missing one. Some Homebrew
  # makensis builds abort with std::bad_alloc on any input, including a
  # two-line script; falling back keeps the build producing a usable artifact.
  nsis_arguments=(
    "-DVERSION=$version"
    "-DSOURCE_DIR=$payload"
    "-DOUTPUT_FILE=$installer"
    build/windows/installer.nsi
  )

  if makensis "${nsis_arguments[@]}"; then
    artifact="$installer"
    installer_built=1
  elif [ "$(uname -s)" = "Darwin" ] && command -v lldb >/dev/null 2>&1; then
    # Workaround for a makensis bug on Apple silicon.
    #
    # Generating a UNICODE installer aborts with std::bad_alloc while writing
    # the language tables. Established by bisection: an ANSI installer
    # (Unicode false) builds fine, the failure is identical on 3.11 and 3.12
    # and on both the bottle and a from-source build, and it is not caused by
    # missing stubs or language files, environment variables, ASLR,
    # MallocNanoZone, or resource limits.
    #
    # The same makensis run under lldb completes and emits a byte-valid
    # Nullsoft installer, so this retries there. Switching to ANSI would
    # "work" too, but an ANSI installer mangles non-ASCII install paths and
    # UI text, which is not an acceptable trade for a product with
    # non-English users.
    #
    # This affects only macOS hosts. Windows and Linux use the branch above.
    printf 'makensis aborted; retrying under lldb (see comment).\n' >&2
    if lldb -b -o run -- \
      "$(command -v makensis)" "${nsis_arguments[@]}" >/dev/null 2>&1 &&
      [ -f "$installer" ]; then
      artifact="$installer"
      installer_built=1
      printf 'installer built via the lldb workaround.\n'
    else
      printf 'lldb retry failed; falling back to a portable .zip.\n' >&2
    fi
  else
    printf 'makensis failed; falling back to a portable .zip.\n' >&2
  fi
fi

if [ "$installer_built" -eq 0 ]; then
  # No NSIS: ship a portable zip rather than nothing. The executable is the
  # same either way; only the install affordance differs.
  printf 'makensis not found, producing a portable .zip instead.\n'
  printf 'Install NSIS for an installer: brew install nsis / choco install nsis\n'
  cat > "$payload/INSTALL.txt" <<INSTALL
Password manager $version (portable)

1. Extract this folder anywhere you can write, for example
   %LOCALAPPDATA%\\Programs\\PasswordManager.
2. Run $BINARY_NAME.

The executable is not signed with an Authenticode certificate, so Windows
SmartScreen warns on first run: choose "More info" then "Run anyway".

Your vault is stored under %APPDATA% and is NOT inside this folder, so
deleting this folder does not delete your passwords.
INSTALL
  if command -v zip >/dev/null 2>&1; then
    (cd "$staging_root" && zip -qr "$portable" \
      "PasswordManager-$version-windows-$architecture")
  else
    ditto -c -k --keepParent "$payload" "$portable"
  fi
  artifact="$portable"
fi

if [ "$keep_stage" -eq 0 ]; then
  rm -rf "$staging_root"
else
  printf 'Kept the payload in %s\n' "$payload"
fi

step "Result"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$artifact"
else
  shasum -a 256 "$artifact"
fi
printf '\nArtifact: %s\n' "$artifact"
printf '\nThe installer is not signed with an Authenticode certificate, so\n'
printf 'SmartScreen warns on first run: choose "More info" then "Run anyway".\n'
printf 'Your vault lives under %%APPDATA%% and is never removed by uninstall.\n'
