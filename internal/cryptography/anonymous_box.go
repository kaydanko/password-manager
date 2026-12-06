package cryptography

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// Anonymous-box sizes are fixed by golang.org/x/crypto/nacl/box. The maximum
// plaintext keeps every sealed value representable by the PMA1 uint16 length.
const (
	AnonymousBoxPublicKeyLength  = 32
	AnonymousBoxPrivateKeyLength = 32
	AnonymousBoxOverhead         = box.AnonymousOverhead
	AnonymousBoxMaxCiphertext    = 1<<16 - 1
	AnonymousBoxMaxPlaintext     = AnonymousBoxMaxCiphertext - AnonymousBoxOverhead
)

var (
	ErrInvalidAnonymousBoxPublicKey  = errors.New("invalid anonymous box public key")
	ErrInvalidAnonymousBoxPrivateKey = errors.New("invalid anonymous box private key")
	ErrInvalidAnonymousBoxPlaintext  = errors.New("invalid anonymous box plaintext")
	ErrInvalidAnonymousBoxCiphertext = errors.New("invalid anonymous box ciphertext")
	ErrAnonymousBoxSeal              = errors.New("anonymous box sealing failed")
	ErrAnonymousBoxAuthentication    = errors.New("anonymous box authentication failed")
)

// This scalar is public and fixed because validation only needs X25519's
// all-zero shared-secret check. It is not used to encrypt or authenticate.
var anonymousBoxPublicKeyValidationScalar = [AnonymousBoxPrivateKeyLength]byte{
	0xa5, 0x5a, 0xc3, 0x3c, 0x96, 0x69, 0xf0, 0x0f,
	0x78, 0x87, 0x1e, 0xe1, 0x4b, 0xb4, 0x2d, 0xd2,
	0x55, 0xaa, 0x99, 0x66, 0x3c, 0xc3, 0x0f, 0xf0,
	0x87, 0x78, 0xe1, 0x1e, 0xb4, 0x4b, 0xd2, 0x2d,
}

// ValidateAnonymousBoxPublicKey rejects malformed and low-order Curve25519
// recipient points. All failures deliberately use one stable, secret-free
// error so callers cannot distinguish attacker-controlled key details.
func ValidateAnonymousBoxPublicKey(recipientPublicKey []byte) error {
	if len(recipientPublicKey) != AnonymousBoxPublicKeyLength {
		return ErrInvalidAnonymousBoxPublicKey
	}
	if _, err := curve25519.X25519(
		anonymousBoxPublicKeyValidationScalar[:],
		recipientPublicKey,
	); err != nil {
		return ErrInvalidAnonymousBoxPublicKey
	}
	return nil
}

// SealAnonymous encrypts plaintext to a receiver without authenticating the
// sender. The exact upstream API is box.SealAnonymous(out, message, recipient,
// rand); see https://pkg.go.dev/golang.org/x/crypto/nacl/box#SealAnonymous.
func SealAnonymous(plaintext, recipientPublicKey []byte) ([]byte, error) {
	if err := ValidateAnonymousBoxPublicKey(recipientPublicKey); err != nil {
		return nil, err
	}
	if len(plaintext) > AnonymousBoxMaxPlaintext {
		return nil, ErrInvalidAnonymousBoxPlaintext
	}

	var recipient [AnonymousBoxPublicKeyLength]byte
	copy(recipient[:], recipientPublicKey)
	sealed, err := box.SealAnonymous(nil, plaintext, &recipient, rand.Reader)
	if err != nil {
		return nil, ErrAnonymousBoxSeal
	}
	return sealed, nil
}

// OpenAnonymous authenticates and decrypts a value from SealAnonymous. The
// exact upstream API is box.OpenAnonymous(out, box, publicKey, privateKey); see
// https://pkg.go.dev/golang.org/x/crypto/nacl/box#OpenAnonymous.
func OpenAnonymous(
	ciphertext, recipientPublicKey, recipientPrivateKey []byte,
) ([]byte, error) {
	if len(recipientPublicKey) != AnonymousBoxPublicKeyLength {
		return nil, ErrInvalidAnonymousBoxPublicKey
	}
	if len(recipientPrivateKey) != AnonymousBoxPrivateKeyLength {
		return nil, ErrInvalidAnonymousBoxPrivateKey
	}
	if len(ciphertext) < AnonymousBoxOverhead ||
		len(ciphertext) > AnonymousBoxMaxCiphertext {
		return nil, ErrInvalidAnonymousBoxCiphertext
	}

	var publicKey [AnonymousBoxPublicKeyLength]byte
	var privateKey [AnonymousBoxPrivateKeyLength]byte
	copy(publicKey[:], recipientPublicKey)
	copy(privateKey[:], recipientPrivateKey)
	defer wipeAnonymousBoxKey(privateKey[:])

	plaintext, ok := box.OpenAnonymous(
		nil,
		ciphertext,
		&publicKey,
		&privateKey,
	)
	if !ok {
		return nil, ErrAnonymousBoxAuthentication
	}
	return plaintext, nil
}

func wipeAnonymousBoxKey(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
