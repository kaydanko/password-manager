package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// releaseFixture is a key directory with matching pinned public keys and a
// signed manifest.
type releaseFixture struct {
	keyDir   string
	pubDir   string
	manifest string
}

func newReleaseFixture(t *testing.T) releaseFixture {
	t.Helper()
	root := t.TempDir()
	keyDir := filepath.Join(root, "private")
	if _, err := generateKeys(keyDir); err != nil {
		t.Fatalf("generateKeys: %v", err)
	}
	pubDir := filepath.Join(root, "public")
	if err := os.Mkdir(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ed25519PublicKeyFile, mldsaPublicKeyFile} {
		data, err := os.ReadFile(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pubDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifest := filepath.Join(root, "SHA256SUMS")
	contents := "0123abcd  PasswordManager-9.9.9-macOS.dmg\n"
	if err := os.WriteFile(manifest, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := signFile(manifest, keyDir, pubDir); err != nil {
		t.Fatalf("signFile: %v", err)
	}
	return releaseFixture{keyDir: keyDir, pubDir: pubDir, manifest: manifest}
}

func TestSignedManifestVerifies(t *testing.T) {
	fixture := newReleaseFixture(t)
	if err := verifyFile(fixture.manifest, fixture.pubDir); err != nil {
		t.Fatalf("verifyFile: %v", err)
	}

	edSignature, err := os.ReadFile(fixture.manifest + ed25519SignatureSuffix)
	if err != nil {
		t.Fatal(err)
	}
	mlSignature, err := os.ReadFile(fixture.manifest + mldsaSignatureSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if len(edSignature) != ed25519.SignatureSize {
		t.Fatalf("Ed25519 signature is %d bytes", len(edSignature))
	}
	if len(mlSignature) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("ML-DSA-65 signature is %d bytes", len(mlSignature))
	}
}

func TestEditedManifestFailsVerification(t *testing.T) {
	fixture := newReleaseFixture(t)
	if err := os.WriteFile(fixture.manifest,
		[]byte("ffffffff  PasswordManager-9.9.9-macOS.dmg\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFile(fixture.manifest, fixture.pubDir); err == nil {
		t.Fatal("an edited manifest verified")
	}
}

// TestEachSignatureIsRequired is the hybrid property: a valid signature in
// one scheme never compensates for a missing or broken one in the other.
func TestEachSignatureIsRequired(t *testing.T) {
	tests := []struct {
		name   string
		suffix string
		want   error
	}{
		{"Ed25519", ed25519SignatureSuffix, errEd25519Signature},
		{"ML-DSA-65", mldsaSignatureSuffix, errMLDSASignature},
	}
	for _, test := range tests {
		t.Run(test.name+" corrupted", func(t *testing.T) {
			fixture := newReleaseFixture(t)
			path := fixture.manifest + test.suffix
			signature, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			signature[len(signature)/2] ^= 0x01
			if err := os.WriteFile(path, signature, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := verifyFile(fixture.manifest, fixture.pubDir); !errors.Is(err, test.want) {
				t.Fatalf("verifyFile error = %v, want %v", err, test.want)
			}
		})
		t.Run(test.name+" truncated", func(t *testing.T) {
			fixture := newReleaseFixture(t)
			path := fixture.manifest + test.suffix
			signature, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, signature[:len(signature)-1], 0o644); err != nil {
				t.Fatal(err)
			}
			if err := verifyFile(fixture.manifest, fixture.pubDir); !errors.Is(err, test.want) {
				t.Fatalf("verifyFile error = %v, want %v", err, test.want)
			}
		})
		t.Run(test.name+" missing", func(t *testing.T) {
			fixture := newReleaseFixture(t)
			if err := os.Remove(fixture.manifest + test.suffix); err != nil {
				t.Fatal(err)
			}
			if err := verifyFile(fixture.manifest, fixture.pubDir); err == nil {
				t.Fatal("a manifest with one signature missing verified")
			}
		})
	}
}

func TestVerificationRejectsOtherKeys(t *testing.T) {
	fixture := newReleaseFixture(t)
	other := newReleaseFixture(t)
	if err := verifyFile(fixture.manifest, other.pubDir); err == nil {
		t.Fatal("a manifest verified against another release key pair")
	}
}

func TestSignRefusesKeysThatDoNotMatchThePins(t *testing.T) {
	fixture := newReleaseFixture(t)
	other := newReleaseFixture(t)
	err := signFile(fixture.manifest, other.keyDir, fixture.pubDir)
	if !errors.Is(err, errKeyMismatch) {
		t.Fatalf("signFile error = %v, want errKeyMismatch", err)
	}
	// The earlier, valid signatures are left in place.
	if err := verifyFile(fixture.manifest, fixture.pubDir); err != nil {
		t.Fatalf("existing signatures were damaged: %v", err)
	}
}

func TestKeygenRefusesToOverwrite(t *testing.T) {
	fixture := newReleaseFixture(t)
	before, err := os.ReadFile(filepath.Join(fixture.keyDir, mldsaPrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generateKeys(fixture.keyDir); !errors.Is(err, errKeyExists) {
		t.Fatalf("generateKeys error = %v, want errKeyExists", err)
	}
	after, err := os.ReadFile(filepath.Join(fixture.keyDir, mldsaPrivateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("generateKeys replaced an existing private key")
	}
}

func TestPrivateKeysArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits do not apply on Windows")
	}
	fixture := newReleaseFixture(t)
	for _, name := range []string{ed25519PrivateKeyFile, mldsaPrivateKeyFile} {
		info, err := os.Stat(filepath.Join(fixture.keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s has mode %v, want 0600", name, perm)
		}
	}

	if err := os.Chmod(filepath.Join(fixture.keyDir, mldsaPrivateKeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPrivateKeys(fixture.keyDir); !errors.Is(err, errInvalidKey) {
		t.Fatalf("loadPrivateKeys error = %v, want errInvalidKey", err)
	}
}

func writePublicPEM(t *testing.T, path string, key any) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: publicKeyPEMType, Bytes: der})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPinnedKeysMustBeTheExpectedAlgorithms(t *testing.T) {
	t.Run("Ed25519 key in the ML-DSA slot", func(t *testing.T) {
		fixture := newReleaseFixture(t)
		edKey, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		writePublicPEM(t, filepath.Join(fixture.pubDir, mldsaPublicKeyFile), edKey)
		if _, err := loadPublicKeys(fixture.pubDir); !errors.Is(err, errInvalidKey) {
			t.Fatalf("loadPublicKeys error = %v, want errInvalidKey", err)
		}
	})
	t.Run("ML-DSA-44 instead of ML-DSA-65", func(t *testing.T) {
		fixture := newReleaseFixture(t)
		weaker, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		writePublicPEM(t, filepath.Join(fixture.pubDir, mldsaPublicKeyFile), weaker.PublicKey())
		if _, err := loadPublicKeys(fixture.pubDir); !errors.Is(err, errInvalidKey) {
			t.Fatalf("loadPublicKeys error = %v, want errInvalidKey", err)
		}
	})
	t.Run("trailing data after the PEM block", func(t *testing.T) {
		fixture := newReleaseFixture(t)
		path := filepath.Join(fixture.pubDir, ed25519PublicKeyFile)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, data...)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadPublicKeys(fixture.pubDir); !errors.Is(err, errInvalidKey) {
			t.Fatalf("loadPublicKeys error = %v, want errInvalidKey", err)
		}
	})
}

func TestCommandLine(t *testing.T) {
	fixture := newReleaseFixture(t)
	var stdout, stderr bytes.Buffer

	if code := run([]string{"verify", "-pub", fixture.pubDir, fixture.manifest},
		&stdout, &stderr); code != 0 {
		t.Fatalf("verify exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "OK:") {
		t.Fatalf("verify output %q", stdout.String())
	}

	stdout.Reset()
	if code := run([]string{"fingerprint", "-pub", fixture.pubDir},
		&stdout, &stderr); code != 0 {
		t.Fatalf("fingerprint exited %d: %s", code, stderr.String())
	}
	lines := regexp.MustCompile(`(?m)^(Ed25519|ML-DSA-65) +SHA-256 [0-9a-f]{64}$`).
		FindAllString(stdout.String(), -1)
	if len(lines) != 2 {
		t.Fatalf("fingerprint output %q", stdout.String())
	}

	if err := os.Remove(fixture.manifest + mldsaSignatureSuffix); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify", "-pub", fixture.pubDir, fixture.manifest},
		&stdout, &stderr); code != 1 {
		t.Fatalf("verify without the ML-DSA signature exited %d, want 1", code)
	}
	for _, args := range [][]string{nil, {"bogus"}, {"sign", "file"}, {"verify"}} {
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%q) exited %d, want 2", args, code)
		}
	}
}

// TestOpenSSLVerifiesRelease checks that a person without this tool can
// verify a release with OpenSSL 3.5 or newer, as docs/HOW_TO.md describes.
func TestOpenSSLVerifiesRelease(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on PATH")
	}
	version, err := exec.Command(openssl, "version").Output()
	if err != nil {
		t.Skipf("openssl version: %v", err)
	}
	match := regexp.MustCompile(`^OpenSSL (\d+)\.(\d+)`).FindSubmatch(version)
	if match == nil {
		t.Skipf("not OpenSSL: %s", version)
	}
	major, _ := strconv.Atoi(string(match[1]))
	minor, _ := strconv.Atoi(string(match[2]))
	if major < 3 || (major == 3 && minor < 5) {
		t.Skipf("ML-DSA needs OpenSSL 3.5 or newer, have %s", version)
	}

	fixture := newReleaseFixture(t)
	for _, check := range []struct{ key, suffix string }{
		{ed25519PublicKeyFile, ed25519SignatureSuffix},
		{mldsaPublicKeyFile, mldsaSignatureSuffix},
	} {
		output, err := exec.Command(openssl, "pkeyutl", "-verify", "-rawin",
			"-pubin", "-inkey", filepath.Join(fixture.pubDir, check.key),
			"-in", fixture.manifest, "-sigfile", fixture.manifest+check.suffix,
		).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl rejected %s: %v\n%s", check.suffix, err, output)
		}
	}
}
