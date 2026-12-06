package cryptography

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

var (
	testPSKID = []byte("test psk id")
	testInfo  = []byte("test info")
)

func newTestReceiver(t *testing.T) (publicKey, privateKey, psk []byte) {
	t.Helper()
	publicKey, privateKey, psk, err := GenerateHPKEPSKReceiver()
	if err != nil {
		t.Fatalf("GenerateHPKEPSKReceiver: %v", err)
	}
	if err := ValidateHPKEPSKPairing(publicKey, psk); err != nil {
		t.Fatalf("a generated pairing does not validate: %v", err)
	}
	return publicKey, privateKey, psk
}

func TestHPKEPSKRoundTripKeepsTheAlertSize(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, psk := newTestReceiver(t)
	plaintext := bytes.Repeat([]byte{0x42}, 42)
	aad := []byte("header")

	sealed, err := SealHPKEPSK(plaintext, publicKey, psk, testPSKID, testInfo, aad)
	if err != nil {
		t.Fatalf("SealHPKEPSK: %v", err)
	}
	// The PMA1 anonymous box had the same 48-byte overhead, so an alert record
	// keeps its length and its airtime.
	if len(sealed) != len(plaintext)+HPKEPSKOverhead || HPKEPSKOverhead != 48 {
		t.Fatalf("sealed length = %d, want %d", len(sealed), len(plaintext)+48)
	}
	opened, err := OpenHPKEPSK(sealed, privateKey, psk, testPSKID, testInfo, aad)
	if err != nil {
		t.Fatalf("OpenHPKEPSK: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("OpenHPKEPSK() = %x, want %x", opened, plaintext)
	}
}

func TestHPKEPSKSealsAreRandomized(t *testing.T) {
	t.Parallel()
	publicKey, _, psk := newTestReceiver(t)
	first, err := SealHPKEPSK([]byte("alert"), publicKey, psk, testPSKID, testInfo, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := SealHPKEPSK([]byte("alert"), publicKey, psk, testPSKID, testInfo, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first[:HPKEPSKPublicKeyLength], second[:HPKEPSKPublicKeyLength]) ||
		bytes.Equal(first, second) {
		t.Fatal("two seals reused the ephemeral key")
	}
}

// TestHPKEPSKNeedsBothThePrivateKeyAndThePSK is the property the duress alert
// relies on: a recording is safe while either secret is.
func TestHPKEPSKNeedsBothThePrivateKeyAndThePSK(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, psk := newTestReceiver(t)
	_, otherPrivateKey, otherPSK := newTestReceiver(t)
	aad := []byte("header")
	sealed, err := SealHPKEPSK([]byte("alert"), publicKey, psk, testPSKID, testInfo, aad)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		sealed     []byte
		privateKey []byte
		psk        []byte
		pskID      []byte
		info       []byte
		aad        []byte
	}{
		{"wrong PSK", sealed, privateKey, otherPSK, testPSKID, testInfo, aad},
		{"wrong private key", sealed, otherPrivateKey, psk, testPSKID, testInfo, aad},
		{"wrong PSK ID", sealed, privateKey, psk, []byte("other id"), testInfo, aad},
		{"wrong info", sealed, privateKey, psk, testPSKID, []byte("other info"), aad},
		{"wrong aad", sealed, privateKey, psk, testPSKID, testInfo, []byte("other")},
		{"changed enc", flipByte(sealed, 0), privateKey, psk, testPSKID, testInfo, aad},
		{"changed ciphertext", flipByte(sealed, HPKEPSKPublicKeyLength), privateKey, psk, testPSKID, testInfo, aad},
		{"changed tag", flipByte(sealed, len(sealed)-1), privateKey, psk, testPSKID, testInfo, aad},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := OpenHPKEPSK(
				test.sealed, test.privateKey, test.psk, test.pskID, test.info, test.aad,
			); !errors.Is(err, ErrHPKEAuthentication) {
				t.Fatalf("OpenHPKEPSK error = %v, want authentication failure", err)
			}
		})
	}
}

func TestHPKEPSKRejectsBadPairingsBeforeUse(t *testing.T) {
	t.Parallel()
	publicKey, _, psk := newTestReceiver(t)
	lowOrderOne := make([]byte, HPKEPSKPublicKeyLength)
	lowOrderOne[0] = 1

	keys := map[string][]byte{
		"nil":            nil,
		"short":          publicKey[:31],
		"long":           append(append([]byte(nil), publicKey...), 0),
		"low order zero": make([]byte, HPKEPSKPublicKeyLength),
		"low order one":  lowOrderOne,
	}
	for name, key := range keys {
		if err := ValidateHPKEPSKPairing(key, psk); !errors.Is(err, ErrInvalidHPKEPublicKey) {
			t.Errorf("%s key: ValidateHPKEPSKPairing = %v", name, err)
		}
		if _, err := SealHPKEPSK([]byte("alert"), key, psk, testPSKID, testInfo, nil); !errors.Is(
			err, ErrInvalidHPKEPublicKey,
		) {
			t.Errorf("%s key: SealHPKEPSK = %v", name, err)
		}
	}

	secrets := map[string][]byte{
		"nil":      nil,
		"short":    psk[:31],
		"long":     append(append([]byte(nil), psk...), 0),
		"all zero": make([]byte, HPKEPSKSecretLength),
	}
	for name, secret := range secrets {
		if err := ValidateHPKEPSKPairing(publicKey, secret); !errors.Is(err, ErrInvalidHPKESecret) {
			t.Errorf("%s PSK: ValidateHPKEPSKPairing = %v", name, err)
		}
		if _, err := SealHPKEPSK([]byte("alert"), publicKey, secret, testPSKID, testInfo, nil); !errors.Is(
			err, ErrInvalidHPKESecret,
		) {
			t.Errorf("%s PSK: SealHPKEPSK = %v", name, err)
		}
	}

	if _, err := SealHPKEPSK([]byte("alert"), publicKey, psk, nil, testInfo, nil); !errors.Is(
		err, ErrInvalidHPKEContext,
	) {
		t.Errorf("empty PSK ID: SealHPKEPSK = %v", err)
	}
	if _, err := SealHPKEPSK(
		make([]byte, HPKEPSKMaxPlaintext+1), publicKey, psk, testPSKID, testInfo, nil,
	); !errors.Is(err, ErrInvalidHPKEPlaintext) {
		t.Errorf("oversized plaintext: SealHPKEPSK = %v", err)
	}
}

func TestHPKEPSKOpenRejectsMalformedInputsBeforeUse(t *testing.T) {
	t.Parallel()
	_, privateKey, psk := newTestReceiver(t)
	valid := make([]byte, HPKEPSKOverhead)

	if _, err := OpenHPKEPSK(valid, privateKey[:31], psk, testPSKID, testInfo, nil); !errors.Is(
		err, ErrInvalidHPKEPrivateKey,
	) {
		t.Errorf("short private key: %v", err)
	}
	if _, err := OpenHPKEPSK(valid, privateKey, make([]byte, 32), testPSKID, testInfo, nil); !errors.Is(
		err, ErrInvalidHPKESecret,
	) {
		t.Errorf("zero PSK: %v", err)
	}
	if _, err := OpenHPKEPSK(valid, privateKey, psk, nil, testInfo, nil); !errors.Is(
		err, ErrInvalidHPKEContext,
	) {
		t.Errorf("empty PSK ID: %v", err)
	}
	for _, length := range []int{0, HPKEPSKOverhead - 1, HPKEPSKMaxCiphertext + 1} {
		if _, err := OpenHPKEPSK(
			make([]byte, length), privateKey, psk, testPSKID, testInfo, nil,
		); !errors.Is(err, ErrInvalidHPKECiphertext) {
			t.Errorf("ciphertext of %d bytes: %v", length, err)
		}
	}
}

// TestHPKEPSKOpensTheRFC9180Vector pins the suite and mode to the published
// test vector (RFC 9180 appendix A.2.2: DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256, ChaCha20Poly1305, mode_psk), so a dependency change that
// altered the construction would fail here.
func TestHPKEPSKOpensTheRFC9180Vector(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/rfc9180_a22_psk.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Mode, KEMID, KDFID, AEADID int
		Info, SkRm, PkRm, Enc      string
		PSK                        string `json:"psk"`
		PSKID                      string `json:"psk_id"`
		Encryptions                []struct {
			AAD, CT, PT string
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	first := vector.Encryptions[0]
	sealed := append(decode(vector.Enc), decode(first.CT)...)

	opened, err := OpenHPKEPSK(
		sealed,
		decode(vector.SkRm),
		decode(vector.PSK),
		decode(vector.PSKID),
		decode(vector.Info),
		decode(first.AAD),
	)
	if err != nil {
		t.Fatalf("OpenHPKEPSK(RFC 9180 A.2.2): %v", err)
	}
	if !bytes.Equal(opened, decode(first.PT)) {
		t.Fatalf("plaintext = %x, want %x", opened, decode(first.PT))
	}
	if err := ValidateHPKEPSKPairing(decode(vector.PkRm), decode(vector.PSK)); err != nil {
		t.Fatalf("the RFC pairing does not validate: %v", err)
	}
}

func TestHPKEPSKErrorsDoNotExposeInputs(t *testing.T) {
	t.Parallel()
	secret := "input-secret-marker"
	publicKey, privateKey, psk := newTestReceiver(t)
	failures := []error{}
	_, err := SealHPKEPSK([]byte(secret), []byte(secret), psk, testPSKID, testInfo, nil)
	failures = append(failures, err)
	_, err = SealHPKEPSK([]byte(secret), publicKey, []byte(secret), testPSKID, testInfo, nil)
	failures = append(failures, err)
	_, err = OpenHPKEPSK(
		append(make([]byte, HPKEPSKOverhead), secret...),
		privateKey, psk, testPSKID, testInfo, nil,
	)
	failures = append(failures, err)
	for _, err := range failures {
		if err == nil {
			t.Fatal("an invalid input was accepted")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error exposed input: %v", err)
		}
	}
}

func flipByte(value []byte, index int) []byte {
	changed := append([]byte(nil), value...)
	changed[index] ^= 0x01
	return changed
}
