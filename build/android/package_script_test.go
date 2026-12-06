package android

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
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

func TestPackageScriptShipsTheBiometricBridge(t *testing.T) {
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
		`zip -q -d "$staged_artifact" 'META-INF/*'`,
		`--alignment-preserved`,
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

func TestPackageScriptSignsWithTheRotatedReleaseKey(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}
	text := string(script)

	for _, required := range []string{
		// Fyne's own signature must be the legacy key that heads the lineage,
		// and the key printed in Fyne's source must be its private half.
		`ANDROID_LEGACY_CERT_SHA256="7406e14b77b33749bdd9a52204f99c25ba1e88563a75ebf9c9f4c853e6973846"`,
		`"$certificate_digest" != "$ANDROID_LEGACY_CERT_SHA256"`,
		`"$key_public" != "$certificate_public"`,
		// The committed lineage is the one pinned here, checked by apksigner
		// before the build and again inside the signed APK.
		`"$lineage_digest" != "$ANDROID_SIGNING_LINEAGE_SHA256"`,
		`"$apksigner" lineage --in "$signing_lineage" --print-certs`,
		`"$apksigner" lineage --in "$staged_artifact" --print-certs`,
		`Has rollback capability      : false`,
		// v3 with the release key from Android 9, not only from Android 13.
		`ANDROID_ROTATION_MIN_SDK=28`,
		`--lineage "$signing_lineage"`,
		`--rotation-min-sdk-version "$ANDROID_ROTATION_MIN_SDK"`,
		`--next-signer`,
		`--ks-key-alias "$ANDROID_RELEASE_KEY_ALIAS"`,
		`--debuggable-apk-permitted false`,
		`'Verified using v3 scheme (APK Signature Scheme v3): true'`,
		`"V3.0 Signer: certificate SHA-256 digest: $ANDROID_RELEASE_CERT_SHA256"`,
		`grep -Fq 'V3.1 Signer'`,
		`"V2 Signer: certificate SHA-256 digest: $ANDROID_LEGACY_CERT_SHA256"`,
		`'Number of signers: 1'`,
		// The private key stays outside the repository and private to its
		// owner; its password comes over a pipe.
		`release keystore must live outside the repository`,
		`(8#$keystore_mode & 8#077) != 0`,
		`security find-generic-password -s "$ANDROID_KEYCHAIN_SERVICE" -w |`,
		`sign_apk --ks-pass stdin`,
	} {
		if !strings.Contains(text, required) {
			t.Errorf("package.sh is missing release-signing gate %q", required)
		}
	}

	if regexp.MustCompile(`--(ks|key)-pass (pass|env):`).MatchString(text) {
		t.Error("package.sh must not put the keystore password in argv or the environment")
	}

	// apksigner signs v1/v2 with the first signer and v3 with the last: the
	// legacy key must come before --next-signer and the keystore after it.
	sign := text[strings.Index(text, "sign_apk() {"):]
	sign = sign[:strings.Index(sign, "\n}\n")]
	legacy := strings.Index(sign, `--key "$signing_stage/key.pk8"`)
	next := strings.Index(sign, "--next-signer")
	release := strings.Index(sign, `--ks "$release_keystore"`)
	if legacy < 0 || next < 0 || release < 0 || !(legacy < next && next < release) {
		t.Error("sign_apk must pass the legacy signer first and the release keystore after --next-signer")
	}
}

func TestTheAPKIsNotDebuggable(t *testing.T) {
	manifest, err := os.ReadFile("../../cmd/password-manager/AndroidManifest.xml")
	if err != nil {
		t.Fatalf("ReadFile(AndroidManifest.xml): %v", err)
	}
	if !strings.Contains(string(manifest), `android:debuggable="false"`) ||
		strings.Contains(string(manifest), `android:debuggable="true"`) {
		t.Error(`AndroidManifest.xml must declare android:debuggable="false"`)
	}

	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}
	for _, required := range []string{
		`'android:debuggable="false"'`,
		`AndroidManifest.xml must not be debuggable`,
		`application-debuggable`,
		`packaged APK must not be debuggable`,
		`PasswordManager-$version-android-arm64.apk"`,
	} {
		if !strings.Contains(string(script), required) {
			t.Errorf("package.sh is missing non-debuggable gate %q", required)
		}
	}
	if strings.Contains(string(script), "arm64-debug") {
		t.Error("the APK is no longer a debug build and must not be named like one")
	}
}

// Capability bits of a past signer in a SigningCertificateLineage, and the
// APK Signature Scheme id of RSASSA-PKCS1-v1_5 with SHA2-256.
const (
	capabilityInstalledData = 1
	capabilityRollback      = 8
	signatureRSAPKCS1SHA256 = 0x0103
	lineageFileMagic        = 0x3eff39d1
)

func TestTheCommittedLineageRotatesFromTheLegacyKeyWithoutRollback(t *testing.T) {
	script, err := os.ReadFile("package.sh")
	if err != nil {
		t.Fatalf("ReadFile(package.sh): %v", err)
	}
	pinned := func(name string) string {
		match := regexp.MustCompile(`(?m)^readonly ` + name + `="([0-9a-f]{64})"$`).FindSubmatch(script)
		if match == nil {
			t.Fatalf("package.sh does not pin %s", name)
		}
		return string(match[1])
	}
	legacyDigest := pinned("ANDROID_LEGACY_CERT_SHA256")
	releaseDigest := pinned("ANDROID_RELEASE_CERT_SHA256")

	data, err := os.ReadFile("signing-lineage.bin")
	if err != nil {
		t.Fatalf("ReadFile(signing-lineage.bin): %v", err)
	}
	if got, want := sha256Hex(data), pinned("ANDROID_SIGNING_LINEAGE_SHA256"); got != want {
		t.Fatalf("signing-lineage.bin SHA-256 = %s, package.sh pins %s", got, want)
	}
	nodes, err := parseLineage(data)
	if err != nil {
		t.Fatalf("parseLineage: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("lineage has %d certificates, want legacy then release", len(nodes))
	}
	if got := sha256Hex(nodes[0].certificate); got != legacyDigest {
		t.Errorf("first lineage certificate = %s, want the legacy %s", got, legacyDigest)
	}
	if got := sha256Hex(nodes[1].certificate); got != releaseDigest {
		t.Errorf("second lineage certificate = %s, want the release %s", got, releaseDigest)
	}
	// The legacy signer hands the installed data (the vault) to the release
	// key and nothing else. Above all no rollback: with it, an APK signed by
	// the public legacy key alone could replace a rotated install again.
	if nodes[0].flags != capabilityInstalledData {
		t.Errorf("legacy signer capabilities = %#x, want only installed data (%#x)",
			nodes[0].flags, capabilityInstalledData)
	}
	if nodes[0].flags&capabilityRollback != 0 {
		t.Error("the legacy signer must not have the rollback capability")
	}

	// The proof of rotation: the legacy key signed the release certificate.
	legacy, err := x509.ParseCertificate(nodes[0].certificate)
	if err != nil {
		t.Fatalf("ParseCertificate(legacy): %v", err)
	}
	publicKey, ok := legacy.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("legacy certificate key is %T, want RSA", legacy.PublicKey)
	}
	if nodes[0].nextAlgorithm != signatureRSAPKCS1SHA256 ||
		nodes[1].parentAlgorithm != signatureRSAPKCS1SHA256 {
		t.Fatalf("lineage signature algorithm = %#x/%#x, want %#x",
			nodes[0].nextAlgorithm, nodes[1].parentAlgorithm, signatureRSAPKCS1SHA256)
	}
	digest := sha256.Sum256(nodes[1].signedData)
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], nodes[1].signature); err != nil {
		t.Errorf("the legacy key did not sign the release certificate: %v", err)
	}
}

type lineageNode struct {
	signedData      []byte
	certificate     []byte
	parentAlgorithm uint32
	flags           uint32
	nextAlgorithm   uint32
	signature       []byte
}

// parseLineage reads the file `apksigner rotate` writes: magic, version and a
// length-prefixed V3 lineage, itself a version and a run of length-prefixed
// nodes. A node is the signed data (length-prefixed certificate and the
// algorithm its parent signed it with), the capability flags, the algorithm
// it signs the next certificate with, and its parent's signature over the
// signed data. Every integer is a little-endian uint32.
func parseLineage(data []byte) ([]lineageNode, error) {
	file := lineageReader{data: data}
	if file.uint32() != lineageFileMagic || file.uint32() != 1 {
		return nil, errors.New("not a version 1 SigningCertificateLineage file")
	}
	lineage := lineageReader{data: file.prefixed()}
	if file.err == nil && len(file.data) != 0 {
		return nil, errors.New("trailing bytes after the lineage")
	}
	if lineage.uint32() != 1 {
		return nil, errors.New("not a version 1 V3 lineage")
	}
	var nodes []lineageNode
	for lineage.err == nil && len(lineage.data) > 0 {
		node := lineageReader{data: lineage.prefixed()}
		signedData := node.prefixed()
		signed := lineageReader{data: signedData}
		parsed := lineageNode{
			signedData:      signedData,
			certificate:     signed.prefixed(),
			parentAlgorithm: signed.uint32(),
			flags:           node.uint32(),
			nextAlgorithm:   node.uint32(),
			signature:       node.prefixed(),
		}
		if err := errors.Join(node.err, signed.err); err != nil {
			return nil, err
		}
		if len(node.data) != 0 || len(signed.data) != 0 {
			return nil, errors.New("trailing bytes inside a lineage node")
		}
		nodes = append(nodes, parsed)
	}
	if err := errors.Join(file.err, lineage.err); err != nil {
		return nil, err
	}
	return nodes, nil
}

type lineageReader struct {
	data []byte
	err  error
}

func (r *lineageReader) uint32() uint32 {
	if r.err != nil || len(r.data) < 4 {
		r.err = errors.Join(r.err, errors.New("truncated lineage"))
		return 0
	}
	value := binary.LittleEndian.Uint32(r.data)
	r.data = r.data[4:]
	return value
}

func (r *lineageReader) prefixed() []byte {
	length := r.uint32()
	if r.err != nil || uint64(length) > uint64(len(r.data)) {
		r.err = errors.Join(r.err, errors.New("truncated lineage"))
		return nil
	}
	value := r.data[:length]
	r.data = r.data[length:]
	return value
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
