package cryptography

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestAnonymousBoxRoundTrip(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	plaintext := []byte("PMA1 receiver test payload")

	sealed, err := SealAnonymous(plaintext, publicKey[:])
	if err != nil {
		t.Fatalf("SealAnonymous: %v", err)
	}
	opened, err := OpenAnonymous(sealed, publicKey[:], privateKey[:])
	if err != nil {
		t.Fatalf("OpenAnonymous: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("OpenAnonymous() = %q, want %q", opened, plaintext)
	}
}

func TestAnonymousBoxRejectsLowOrderRecipientPublicKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		publicKey [AnonymousBoxPublicKeyLength]byte
	}{
		{name: "all zero"},
		{name: "one", publicKey: [AnonymousBoxPublicKeyLength]byte{1}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateAnonymousBoxPublicKey(test.publicKey[:]); !errors.Is(
				err,
				ErrInvalidAnonymousBoxPublicKey,
			) {
				t.Fatalf("ValidateAnonymousBoxPublicKey error = %v", err)
			}
			if _, err := SealAnonymous([]byte("alert"), test.publicKey[:]); !errors.Is(
				err,
				ErrInvalidAnonymousBoxPublicKey,
			) {
				t.Fatalf("SealAnonymous error = %v", err)
			}
		})
	}
}

func TestAnonymousBoxAcceptsGeneratedRecipientPublicKey(t *testing.T) {
	t.Parallel()
	publicKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := ValidateAnonymousBoxPublicKey(publicKey[:]); err != nil {
		t.Fatalf("ValidateAnonymousBoxPublicKey: %v", err)
	}
	if _, err := SealAnonymous([]byte("alert"), publicKey[:]); err != nil {
		t.Fatalf("SealAnonymous: %v", err)
	}
}

func TestAnonymousBoxRejectsWrongReceiverAndMutation(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(receiver): %v", err)
	}
	wrongPublic, wrongPrivate, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(wrong receiver): %v", err)
	}
	sealed, err := SealAnonymous([]byte("secret-marker"), publicKey[:])
	if err != nil {
		t.Fatalf("SealAnonymous: %v", err)
	}

	if _, err := OpenAnonymous(
		sealed,
		wrongPublic[:],
		wrongPrivate[:],
	); !errors.Is(err, ErrAnonymousBoxAuthentication) {
		t.Fatalf("wrong receiver error = %v, want authentication failure", err)
	}
	mutated := append([]byte(nil), sealed...)
	mutated[len(mutated)-1] ^= 0x01
	if _, err := OpenAnonymous(
		mutated,
		publicKey[:],
		privateKey[:],
	); !errors.Is(err, ErrAnonymousBoxAuthentication) {
		t.Fatalf("mutated ciphertext error = %v, want authentication failure", err)
	}
}

func TestAnonymousBoxRejectsInvalidLengthsBeforeUse(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tests := []struct {
		name string
		call func() error
		want error
	}{
		{
			name: "short public key seal",
			call: func() error {
				_, err := SealAnonymous(nil, publicKey[:len(publicKey)-1])
				return err
			},
			want: ErrInvalidAnonymousBoxPublicKey,
		},
		{
			name: "oversize plaintext",
			call: func() error {
				_, err := SealAnonymous(
					make([]byte, AnonymousBoxMaxPlaintext+1),
					publicKey[:],
				)
				return err
			},
			want: ErrInvalidAnonymousBoxPlaintext,
		},
		{
			name: "truncated ciphertext",
			call: func() error {
				_, err := OpenAnonymous(
					make([]byte, AnonymousBoxOverhead-1),
					publicKey[:],
					privateKey[:],
				)
				return err
			},
			want: ErrInvalidAnonymousBoxCiphertext,
		},
		{
			name: "oversize ciphertext",
			call: func() error {
				_, err := OpenAnonymous(
					make([]byte, AnonymousBoxMaxCiphertext+1),
					publicKey[:],
					privateKey[:],
				)
				return err
			},
			want: ErrInvalidAnonymousBoxCiphertext,
		},
		{
			name: "short private key",
			call: func() error {
				_, err := OpenAnonymous(
					make([]byte, AnonymousBoxOverhead),
					publicKey[:],
					privateKey[:len(privateKey)-1],
				)
				return err
			},
			want: ErrInvalidAnonymousBoxPrivateKey,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := test.call(); !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestAnonymousBoxErrorsDoNotExposeInputs(t *testing.T) {
	t.Parallel()
	secret := "input-secret-marker"
	_, err := SealAnonymous([]byte(secret), []byte(secret))
	if err == nil {
		t.Fatal("SealAnonymous accepted an invalid public key")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error exposed input: %v", err)
	}
}
