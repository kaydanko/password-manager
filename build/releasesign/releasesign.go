package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Key and signature file names. The public keys use PKIX and the private keys
// PKCS #8, both PEM, and signatures are raw bytes, so OpenSSL 3.5 or newer
// verifies a release without this tool:
//
//	openssl pkeyutl -verify -rawin -pubin -inkey release-mldsa65.pub.pem \
//	    -in SHA256SUMS -sigfile SHA256SUMS.mldsa65.sig
const (
	ed25519PublicKeyFile  = "release-ed25519.pub.pem"
	ed25519PrivateKeyFile = "release-ed25519.key.pem"
	mldsaPublicKeyFile    = "release-mldsa65.pub.pem"
	mldsaPrivateKeyFile   = "release-mldsa65.key.pem"

	ed25519SignatureSuffix = ".ed25519.sig"
	mldsaSignatureSuffix   = ".mldsa65.sig"

	publicKeyPEMType  = "PUBLIC KEY"
	privateKeyPEMType = "PRIVATE KEY"
)

var (
	errKeyExists        = errors.New("a release key already exists")
	errInvalidKey       = errors.New("invalid release key")
	errKeyMismatch      = errors.New("signing keys do not match the pinned public keys")
	errEd25519Signature = errors.New("the Ed25519 signature does not verify")
	errMLDSASignature   = errors.New("the ML-DSA-65 signature does not verify")
)

// publicKeys is the pair a release must verify against. Both signatures are
// required: the release stays authentic while either scheme is unbroken.
type publicKeys struct {
	ed25519 ed25519.PublicKey
	mldsa   *mldsa.PublicKey
}

type privateKeys struct {
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
}

func (keys privateKeys) public() publicKeys {
	return publicKeys{
		ed25519: keys.ed25519.Public().(ed25519.PublicKey),
		mldsa:   keys.mldsa.PublicKey(),
	}
}

// fingerprint is the SHA-256 of a public key's PKIX DER encoding, which is
// also what `openssl pkey -pubin -outform DER | sha256sum` prints.
type fingerprint struct {
	name   string
	digest string
}

func (keys publicKeys) fingerprints() ([]fingerprint, error) {
	edDER, err := x509.MarshalPKIXPublicKey(keys.ed25519)
	if err != nil {
		return nil, fmt.Errorf("encode Ed25519 public key: %w", err)
	}
	mlDER, err := x509.MarshalPKIXPublicKey(keys.mldsa)
	if err != nil {
		return nil, fmt.Errorf("encode ML-DSA-65 public key: %w", err)
	}
	edSum := sha256.Sum256(edDER)
	mlSum := sha256.Sum256(mlDER)
	return []fingerprint{
		{name: "Ed25519", digest: hex.EncodeToString(edSum[:])},
		{name: "ML-DSA-65", digest: hex.EncodeToString(mlSum[:])},
	}, nil
}

// generateKeys writes a new Ed25519 and ML-DSA-65 key pair into dir. It
// refuses to overwrite any existing key file, because replacing a release key
// breaks verification of every release signed with the old one.
func generateKeys(dir string) (publicKeys, error) {
	for _, name := range []string{
		ed25519PublicKeyFile, ed25519PrivateKeyFile,
		mldsaPublicKeyFile, mldsaPrivateKeyFile,
	} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return publicKeys{}, fmt.Errorf("%w: %s", errKeyExists, name)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return publicKeys{}, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return publicKeys{}, err
	}

	_, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return publicKeys{}, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	mlPrivate, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return publicKeys{}, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	private := privateKeys{ed25519: edPrivate, mldsa: mlPrivate}
	public := private.public()

	writes := []struct {
		name    string
		pemType string
		key     any
		private bool
	}{
		{ed25519PrivateKeyFile, privateKeyPEMType, private.ed25519, true},
		{mldsaPrivateKeyFile, privateKeyPEMType, private.mldsa, true},
		{ed25519PublicKeyFile, publicKeyPEMType, public.ed25519, false},
		{mldsaPublicKeyFile, publicKeyPEMType, public.mldsa, false},
	}
	for _, write := range writes {
		var der []byte
		if write.private {
			der, err = x509.MarshalPKCS8PrivateKey(write.key)
		} else {
			der, err = x509.MarshalPKIXPublicKey(write.key)
		}
		if err != nil {
			return publicKeys{}, fmt.Errorf("encode %s: %w", write.name, err)
		}
		mode := fs.FileMode(0o644)
		if write.private {
			mode = 0o600
		}
		encoded := pem.EncodeToMemory(&pem.Block{Type: write.pemType, Bytes: der})
		if err := writeNewFile(filepath.Join(dir, write.name), encoded, mode); err != nil {
			return publicKeys{}, err
		}
	}
	return public, nil
}

// writeNewFile creates path exclusively, so a race with another keygen or a
// planted symlink cannot replace an existing file.
func writeNewFile(path string, data []byte, mode fs.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func readPEM(path, wantType string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != wantType || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: %s is not a single %s PEM block",
			errInvalidKey, filepath.Base(path), wantType)
	}
	return block.Bytes, nil
}

// loadPublicKeys reads the pinned public keys and checks each one is the
// expected algorithm and, for ML-DSA, the ML-DSA-65 parameter set.
func loadPublicKeys(dir string) (publicKeys, error) {
	edDER, err := readPEM(filepath.Join(dir, ed25519PublicKeyFile), publicKeyPEMType)
	if err != nil {
		return publicKeys{}, err
	}
	mlDER, err := readPEM(filepath.Join(dir, mldsaPublicKeyFile), publicKeyPEMType)
	if err != nil {
		return publicKeys{}, err
	}

	edParsed, err := x509.ParsePKIXPublicKey(edDER)
	if err != nil {
		return publicKeys{}, fmt.Errorf("%w: %s: %v", errInvalidKey, ed25519PublicKeyFile, err)
	}
	edKey, ok := edParsed.(ed25519.PublicKey)
	if !ok {
		return publicKeys{}, fmt.Errorf("%w: %s is %T, want Ed25519",
			errInvalidKey, ed25519PublicKeyFile, edParsed)
	}

	mlParsed, err := x509.ParsePKIXPublicKey(mlDER)
	if err != nil {
		return publicKeys{}, fmt.Errorf("%w: %s: %v", errInvalidKey, mldsaPublicKeyFile, err)
	}
	mlKey, ok := mlParsed.(*mldsa.PublicKey)
	if !ok || mlKey.Parameters() != mldsa.MLDSA65() {
		return publicKeys{}, fmt.Errorf("%w: %s is not an ML-DSA-65 key",
			errInvalidKey, mldsaPublicKeyFile)
	}
	return publicKeys{ed25519: edKey, mldsa: mlKey}, nil
}

func loadPrivateKeys(dir string) (privateKeys, error) {
	for _, name := range []string{ed25519PrivateKeyFile, mldsaPrivateKeyFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			return privateKeys{}, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return privateKeys{}, fmt.Errorf(
				"%w: %s is readable by other users (mode %v); chmod 600 it",
				errInvalidKey, name, info.Mode().Perm())
		}
	}

	edDER, err := readPEM(filepath.Join(dir, ed25519PrivateKeyFile), privateKeyPEMType)
	if err != nil {
		return privateKeys{}, err
	}
	mlDER, err := readPEM(filepath.Join(dir, mldsaPrivateKeyFile), privateKeyPEMType)
	if err != nil {
		return privateKeys{}, err
	}
	edParsed, err := x509.ParsePKCS8PrivateKey(edDER)
	if err != nil {
		return privateKeys{}, fmt.Errorf("%w: %s: %v", errInvalidKey, ed25519PrivateKeyFile, err)
	}
	edKey, ok := edParsed.(ed25519.PrivateKey)
	if !ok {
		return privateKeys{}, fmt.Errorf("%w: %s is %T, want Ed25519",
			errInvalidKey, ed25519PrivateKeyFile, edParsed)
	}
	mlParsed, err := x509.ParsePKCS8PrivateKey(mlDER)
	if err != nil {
		return privateKeys{}, fmt.Errorf("%w: %s: %v", errInvalidKey, mldsaPrivateKeyFile, err)
	}
	mlKey, ok := mlParsed.(*mldsa.PrivateKey)
	if !ok || mlKey.PublicKey().Parameters() != mldsa.MLDSA65() {
		return privateKeys{}, fmt.Errorf("%w: %s is not an ML-DSA-65 key",
			errInvalidKey, mldsaPrivateKeyFile)
	}
	return privateKeys{ed25519: edKey, mldsa: mlKey}, nil
}

// signFile signs the file's exact bytes with both keys and writes the two
// detached signatures next to it. Before writing anything it checks that the
// private keys belong to the pinned public keys, and afterwards it verifies
// the result, so a release cannot ship with signatures nobody can check.
func signFile(path, privateDir, publicDir string) error {
	private, err := loadPrivateKeys(privateDir)
	if err != nil {
		return err
	}
	pinned, err := loadPublicKeys(publicDir)
	if err != nil {
		return fmt.Errorf("load pinned public keys: %w", err)
	}
	derived := private.public()
	if !derived.ed25519.Equal(pinned.ed25519) || !derived.mldsa.Equal(pinned.mldsa) {
		return errKeyMismatch
	}

	message, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	edSignature := ed25519.Sign(private.ed25519, message)
	// Hedged signing (FIPS 204, the default) with an empty context string,
	// which is what OpenSSL verifies by default.
	mlSignature, err := private.mldsa.Sign(rand.Reader, message, nil)
	if err != nil {
		return fmt.Errorf("ML-DSA-65 sign: %w", err)
	}

	for _, signature := range []struct {
		suffix string
		value  []byte
	}{
		{ed25519SignatureSuffix, edSignature},
		{mldsaSignatureSuffix, mlSignature},
	} {
		target := path + signature.suffix
		if err := os.Remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := writeNewFile(target, signature.value, 0o644); err != nil {
			return err
		}
	}
	return verifyFile(path, publicDir)
}

// verifyFile succeeds only if both detached signatures verify against the
// pinned public keys.
func verifyFile(path, publicDir string) error {
	keys, err := loadPublicKeys(publicDir)
	if err != nil {
		return err
	}
	message, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	edSignature, err := os.ReadFile(path + ed25519SignatureSuffix)
	if err != nil {
		return err
	}
	mlSignature, err := os.ReadFile(path + mldsaSignatureSuffix)
	if err != nil {
		return err
	}
	if len(edSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(keys.ed25519, message, edSignature) {
		return errEd25519Signature
	}
	if len(mlSignature) != mldsa.MLDSA65SignatureSize ||
		mldsa.Verify(keys.mldsa, message, mlSignature, nil) != nil {
		return errMLDSASignature
	}
	return nil
}
