package storage

import (
	"bytes"
	"errors"
	"testing"
)

func TestSessionSealUsesFreshNonceAndStableSalt(t *testing.T) {
	session, err := NewSessionWithParameters(
		[]byte("master password"),
		cheapTestParameters(),
	)
	if err != nil {
		t.Fatalf("NewSessionWithParameters: %v", err)
	}
	t.Cleanup(session.Clear)

	first, err := session.Seal([]byte("same plaintext"))
	if err != nil {
		t.Fatalf("Seal(first): %v", err)
	}
	second, err := session.Seal([]byte("same plaintext"))
	if err != nil {
		t.Fatalf("Seal(second): %v", err)
	}
	firstParsed, err := parseContainer(first)
	if err != nil {
		t.Fatalf("parseContainer(first): %v", err)
	}
	secondParsed, err := parseContainer(second)
	if err != nil {
		t.Fatalf("parseContainer(second): %v", err)
	}
	if !bytes.Equal(firstParsed.salt, secondParsed.salt) {
		t.Fatal("one session unexpectedly changed salt")
	}
	if bytes.Equal(firstParsed.nonce, secondParsed.nonce) {
		t.Fatal("one session unexpectedly reused a nonce")
	}
}

func TestSessionClearZeroesKeyAndPreventsUse(t *testing.T) {
	session, err := NewSessionWithParameters(
		[]byte("master password"),
		cheapTestParameters(),
	)
	if err != nil {
		t.Fatalf("NewSessionWithParameters: %v", err)
	}
	keyAlias := session.key
	saltAlias := session.salt

	session.Clear()
	for index, value := range keyAlias {
		if value != 0 {
			t.Fatalf("key byte %d was not zeroed", index)
		}
	}
	for index, value := range saltAlias {
		if value != 0 {
			t.Fatalf("salt byte %d was not zeroed", index)
		}
	}
	if _, err := session.Seal([]byte("secret")); !errors.Is(err, ErrSessionCleared) {
		t.Fatalf("Seal after Clear error = %v, want ErrSessionCleared", err)
	}
	if _, err := session.Parameters(); !errors.Is(err, ErrSessionCleared) {
		t.Fatalf("Parameters after Clear error = %v, want ErrSessionCleared", err)
	}
	session.Clear()
}

func TestOpenSessionCanResealWithoutPassword(t *testing.T) {
	password := []byte("master password")
	original := sealTestContainer(t, []byte("original"), password)

	plaintext, session, err := OpenSession(original, password)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	t.Cleanup(session.Clear)
	if !bytes.Equal(plaintext, []byte("original")) {
		t.Fatalf("OpenSession plaintext = %q", plaintext)
	}

	resealed, err := session.Seal([]byte("updated"))
	if err != nil {
		t.Fatalf("Session.Seal: %v", err)
	}
	opened, err := Open(resealed, password)
	if err != nil {
		t.Fatalf("Open(resealed): %v", err)
	}
	if !bytes.Equal(opened, []byte("updated")) {
		t.Fatalf("Open(resealed) = %q", opened)
	}
}
