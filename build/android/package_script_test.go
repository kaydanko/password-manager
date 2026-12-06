package android

import (
	"os"
	"strings"
	"testing"
)

func TestPackageScriptEnforces16KiBELFAlignment(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}

	for _, required := range []string{
		"ANDROID_ELF_PAGE_SIZE=16384",
		"-Wl,-z,max-page-size=$ANDROID_ELF_PAGE_SIZE",
		"llvm-readelf",
		"--program-headers --wide",
		"$((load_alignment))",
		"-lt \"$ANDROID_ELF_PAGE_SIZE\"",
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing 16 KiB ELF gate %q", required)
		}
	}
}

func TestPackageScriptForcesTrimpathWithoutDiscardingGOFLAGS(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}

	for _, required := range []string{
		`packaging_goflags="${GOFLAGS:-}"`,
		`packaging_goflags="${packaging_goflags:+$packaging_goflags }-trimpath"`,
		`GOFLAGS="$packaging_goflags"`,
		`CGO_LDFLAGS="-Wl,-z,max-page-size=$ANDROID_ELF_PAGE_SIZE"`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing build flag propagation %q", required)
		}
	}
}

func TestPackageScriptRejectsLocalBuildPaths(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}

	for _, required := range []string{
		`command -v strings`,
		`unzip -Z1`,
		`(/private)?/(Users|home|var/folders)/`,
		`grep -F "$source_stage"`,
		`strings -a "$packaged_file"`,
		`find "$elf_verify_directory" -type f -print0`,
		`forbidden local build path`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing local-path gate %q", required)
		}
	}
}

func TestPackageScriptShipsTheBiometricBridgeUnderTheSameCertificate(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}

	for _, required := range []string{
		// The bridge is compiled from source on every build, never copied in.
		`internal/platform/biometrics/java`,
		`"$javac" -source 8 -target 8`,
		`-Werror`,
		`"$d8" --release --min-api 21`,
		`classes2.dex`,
		`Lcom/syntrope/passwordmanager/biometric/Bridge;`,
		// Re-signing keeps the 0.1.0 certificate, or the update would not
		// install over an existing copy (and its vault).
		`ANDROID_DEBUG_CERT_SHA256="7406e14b77b33749bdd9a52204f99c25ba1e88563a75ebf9c9f4c853e6973846"`,
		`"$certificate_digest" != "$ANDROID_DEBUG_CERT_SHA256"`,
		`"$key_public" != "$certificate_public"`,
		`zip -q -d "$staged_artifact" 'META-INF/*'`,
		`--alignment-preserved`,
		`certificate SHA-256 digest: $ANDROID_DEBUG_CERT_SHA256`,
		`Number of signers: 1`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing biometric bridge gate %q", required)
		}
	}

	// Signing must come after the last zipalign: aligning a v2-signed APK
	// would break its signature.
	text := string(script)
	align := strings.LastIndex(text, `"$zipalign" -f -P 16 4`)
	sign := strings.Index(text, `"$apksigner" sign`)
	if align < 0 || sign < 0 || sign < align {
		t.Error("package.sh must sign after zipalign, not before")
	}
}

func TestPackageScriptAllowsOnlyTheBiometricPermission(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}

	for _, required := range []string{
		`ALLOWED_ANDROID_PERMISSIONS="android.permission.USE_BIOMETRIC"`,
		`"$source_permissions" != "$ALLOWED_ANDROID_PERMISSIONS"`,
		`"$packaged_permissions" != "$ALLOWED_ANDROID_PERMISSIONS"`,
		`android.permission.INTERNET`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing permission gate %q", required)
		}
	}

	manifest, err := os.ReadFile("../../cmd/password-manager/AndroidManifest.xml")
	if err != nil {
		t.Fatalf("ReadFile(AndroidManifest.xml): %v", err)
	}
	if got := strings.Count(string(manifest), "<uses-permission"); got != 1 {
		t.Errorf("AndroidManifest.xml declares %d permissions, want only USE_BIOMETRIC", got)
	}
	if !strings.Contains(string(manifest), `android:name="android.permission.USE_BIOMETRIC"`) {
		t.Error("AndroidManifest.xml does not declare USE_BIOMETRIC")
	}
	if strings.Contains(string(manifest), "android.permission.INTERNET") {
		t.Error("AndroidManifest.xml must never ask for network access")
	}
}

func TestPackageScriptTakesTheBuildNumberFromTheManifest(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}
	for _, required := range []string{
		`--app-build "$version_code"`,
		`^Build = $version_code\$`,
		`versionCode='$version_code' versionName='$version'`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing build-number gate %q", required)
		}
	}
}
