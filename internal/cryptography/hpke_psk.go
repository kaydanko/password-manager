package cryptography

import (
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/hpke"
	"golang.org/x/crypto/curve25519"
)

// HPKE in PSK mode (RFC 9180, mode_psk) with the suite
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, as implemented
// by github.com/cloudflare/circl/hpke. A sealed value is the encapsulated
// key followed by the AEAD ciphertext:
//
//	enc (32) || ciphertext || tag (16)
//
// Opening needs both the receiver's X25519 private key and the pre-shared
// key. RFC 9180 section 9.1: in PSK mode the secrecy properties "are expected
// to hold if the recipient private key skR and the pre-shared key are not both
// compromised". Section 9.1.3 calls this the hybrid quantum-resistance
// property: someone who records a box and later breaks X25519 with a quantum
// computer still needs the PSK. The RFC notes that this property is not yet
// proven in a quantum security model. It rests on a uniform 256-bit PSK
// entering the HKDF-SHA256 key schedule, where Grover-type search over the
// PSK still leaves about 128 bits.
//
// Each Seal sets up a fresh context with a fresh ephemeral key and seals
// exactly one message, so no nonce is ever reused.
const (
	HPKEPSKPublicKeyLength  = 32
	HPKEPSKPrivateKeyLength = 32
	HPKEPSKSecretLength     = 32
	HPKEPSKOverhead         = HPKEPSKPublicKeyLength + 16
	HPKEPSKMaxCiphertext    = 1<<16 - 1
	HPKEPSKMaxPlaintext     = HPKEPSKMaxCiphertext - HPKEPSKOverhead
)

var (
	ErrInvalidHPKEPublicKey  = errors.New("invalid HPKE public key")
	ErrInvalidHPKEPrivateKey = errors.New("invalid HPKE private key")
	ErrInvalidHPKESecret     = errors.New("invalid HPKE pre-shared key")
	ErrInvalidHPKEContext    = errors.New("invalid HPKE context")
	ErrInvalidHPKEPlaintext  = errors.New("invalid HPKE plaintext")
	ErrInvalidHPKECiphertext = errors.New("invalid HPKE ciphertext")
	ErrHPKESeal              = errors.New("HPKE sealing failed")
	ErrHPKEAuthentication    = errors.New("HPKE authentication failed")
)

var hpkePSKSuite = hpke.NewSuite(
	hpke.KEM_X25519_HKDF_SHA256,
	hpke.KDF_HKDF_SHA256,
	hpke.AEAD_ChaCha20Poly1305,
)

// This scalar is public and fixed because validation only needs X25519's
// all-zero shared-secret check. It is not used to encrypt or authenticate.
var x25519ValidationScalar = [HPKEPSKPrivateKeyLength]byte{
	0xa5, 0x5a, 0xc3, 0x3c, 0x96, 0x69, 0xf0, 0x0f,
	0x78, 0x87, 0x1e, 0xe1, 0x4b, 0xb4, 0x2d, 0xd2,
	0x55, 0xaa, 0x99, 0x66, 0x3c, 0xc3, 0x0f, 0xf0,
	0x87, 0x78, 0xe1, 0x1e, 0xb4, 0x4b, 0xd2, 0x2d,
}

// ValidateHPKEPSKPairing checks what a sender stores when it pairs: a
// receiver X25519 public key that is neither malformed nor of low order, and a
// 32-byte pre-shared key that is not all zeroes. Each input has one stable
// error, so callers cannot learn details of attacker-chosen values.
func ValidateHPKEPSKPairing(recipientPublicKey, psk []byte) error {
	if len(recipientPublicKey) != HPKEPSKPublicKeyLength {
		return ErrInvalidHPKEPublicKey
	}
	if _, err := curve25519.X25519(
		x25519ValidationScalar[:],
		recipientPublicKey,
	); err != nil {
		return ErrInvalidHPKEPublicKey
	}
	// circl does not check PSK length or presence in mode_psk, and RFC 9180
	// requires at least 32 bytes of entropy, so the check lives here.
	if len(psk) != HPKEPSKSecretLength || isAllZero(psk) {
		return ErrInvalidHPKESecret
	}
	return nil
}

// GenerateHPKEPSKReceiver creates what a receiver keeps (its private key and
// the PSK) and what it hands to a sender (its public key and the same PSK).
// The sender never calls it; it exists for receivers and tests.
func GenerateHPKEPSKReceiver() (publicKey, privateKey, psk []byte, err error) {
	public, private, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().
		GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, ErrHPKESeal
	}
	publicKey, err = public.MarshalBinary()
	if err != nil {
		return nil, nil, nil, ErrHPKESeal
	}
	privateKey, err = private.MarshalBinary()
	if err != nil {
		return nil, nil, nil, ErrHPKESeal
	}
	psk = make([]byte, HPKEPSKSecretLength)
	if _, err := rand.Read(psk); err != nil {
		wipeBytes(privateKey)
		return nil, nil, nil, ErrHPKESeal
	}
	return publicKey, privateKey, psk, nil
}

// SealHPKEPSK encrypts one plaintext for the receiver. pskID and info are
// fixed, public protocol labels; aad is authenticated but not encrypted. All
// three must be passed again to OpenHPKEPSK.
func SealHPKEPSK(
	plaintext, recipientPublicKey, psk, pskID, info, aad []byte,
) ([]byte, error) {
	if err := ValidateHPKEPSKPairing(recipientPublicKey, psk); err != nil {
		return nil, err
	}
	if len(pskID) == 0 {
		return nil, ErrInvalidHPKEContext
	}
	if len(plaintext) > HPKEPSKMaxPlaintext {
		return nil, ErrInvalidHPKEPlaintext
	}

	public, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().
		UnmarshalBinaryPublicKey(recipientPublicKey)
	if err != nil {
		return nil, ErrInvalidHPKEPublicKey
	}
	sender, err := hpkePSKSuite.NewSender(public, info)
	if err != nil {
		return nil, ErrHPKESeal
	}
	enc, sealer, err := sender.SetupPSK(rand.Reader, psk, pskID)
	if err != nil {
		return nil, ErrHPKESeal
	}
	ciphertext, err := sealer.Seal(plaintext, aad)
	if err != nil || len(enc) != HPKEPSKPublicKeyLength {
		return nil, ErrHPKESeal
	}
	return append(enc, ciphertext...), nil
}

// OpenHPKEPSK authenticates and decrypts a value from SealHPKEPSK.
func OpenHPKEPSK(
	sealed, recipientPrivateKey, psk, pskID, info, aad []byte,
) ([]byte, error) {
	if len(recipientPrivateKey) != HPKEPSKPrivateKeyLength {
		return nil, ErrInvalidHPKEPrivateKey
	}
	if len(psk) != HPKEPSKSecretLength || isAllZero(psk) {
		return nil, ErrInvalidHPKESecret
	}
	if len(pskID) == 0 {
		return nil, ErrInvalidHPKEContext
	}
	if len(sealed) < HPKEPSKOverhead || len(sealed) > HPKEPSKMaxCiphertext {
		return nil, ErrInvalidHPKECiphertext
	}

	private, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().
		UnmarshalBinaryPrivateKey(recipientPrivateKey)
	if err != nil {
		return nil, ErrInvalidHPKEPrivateKey
	}
	receiver, err := hpkePSKSuite.NewReceiver(private, info)
	if err != nil {
		return nil, ErrHPKEAuthentication
	}
	opener, err := receiver.SetupPSK(
		sealed[:HPKEPSKPublicKeyLength], psk, pskID,
	)
	if err != nil {
		return nil, ErrHPKEAuthentication
	}
	plaintext, err := opener.Open(sealed[HPKEPSKPublicKeyLength:], aad)
	if err != nil {
		return nil, ErrHPKEAuthentication
	}
	return plaintext, nil
}

func isAllZero(value []byte) bool {
	var accumulated byte
	for _, b := range value {
		accumulated |= b
	}
	return accumulated == 0
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
