package application

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"passwordmanager/internal/cryptography"
	"passwordmanager/internal/domain"
)

func TestPrepareDuressAlertProducesOrderedOpaqueRecords(t *testing.T) {
	t.Parallel()
	fixedTime := time.Unix(1_765_432_100, 987_654_321)
	service := NewVaultServiceWithClock(nil, func() time.Time {
		return fixedTime
	})
	secretMarker := "vault-and-credential-secret-marker"
	service.state = domain.VaultUnlocked
	service.duress = true
	service.name = secretMarker
	service.primary = secretMarker
	service.vault = &domain.Vault{Credentials: []domain.Credential{{
		Title:    secretMarker,
		Password: secretMarker,
	}}}

	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	deviceID := bytes.Repeat([]byte{0x5a}, DuressAlertDeviceIDLength)
	records, err := service.PrepareDuressAlert(publicKey[:], deviceID)
	if err != nil {
		t.Fatalf("PrepareDuressAlert: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("record count = %d, want exactly 2", len(records))
	}
	if bytes.Equal(records[0], records[1]) {
		t.Fatal("independently sealed records unexpectedly match")
	}

	compromise := openTestDuressAlert(t, records[0], publicKey, privateKey)
	sos := openTestDuressAlert(t, records[1], publicKey, privateKey)
	if compromise.kind != DuressAlertKindCompromise ||
		sos.kind != DuressAlertKindSOS {
		t.Fatalf("record order = %d, %d; want COMPROMISE, SOS", compromise.kind, sos.kind)
	}
	if compromise.timestamp != fixedTime.UTC().Unix() ||
		sos.timestamp != fixedTime.UTC().Unix() {
		t.Fatalf("timestamps = %d, %d; want %d", compromise.timestamp, sos.timestamp, fixedTime.Unix())
	}
	if compromise.eventID != sos.eventID {
		t.Fatal("records do not share one event ID")
	}
	if compromise.eventID == [DuressAlertEventIDLength]byte{} {
		t.Fatal("event ID was not populated from crypto/rand")
	}
	if !bytes.Equal(compromise.deviceID[:], deviceID) ||
		!bytes.Equal(sos.deviceID[:], deviceID) {
		t.Fatal("record device ID does not match the caller-supplied ID")
	}
	for index, record := range records {
		if len(record) != DuressAlertMaxRecordLength {
			t.Fatalf("record %d length = %d, want %d", index, len(record), DuressAlertMaxRecordLength)
		}
		if bytes.Contains(record, []byte(secretMarker)) {
			t.Fatalf("record %d exposed vault or credential data", index)
		}
	}
}

func TestPrepareDuressAlertRefusesPrimaryAndLockedServices(t *testing.T) {
	t.Parallel()
	publicKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	deviceID := make([]byte, DuressAlertDeviceIDLength)

	primary := NewVaultService(nil)
	primary.state = domain.VaultUnlocked
	if _, err := primary.PrepareDuressAlert(
		publicKey[:],
		deviceID,
	); !errors.Is(err, ErrDuressAlertUnavailable) {
		t.Fatalf("primary service error = %v, want unavailable", err)
	}

	locked := NewVaultService(nil)
	locked.duress = true
	if _, err := locked.PrepareDuressAlert(
		publicKey[:],
		deviceID,
	); !errors.Is(err, ErrDuressAlertUnavailable) {
		t.Fatalf("locked service error = %v, want unavailable", err)
	}
}

func TestPrepareDuressAlertValidatesInputsWithSecretFreeErrors(t *testing.T) {
	t.Parallel()
	service := NewVaultService(nil)
	service.state = domain.VaultUnlocked
	service.duress = true
	service.name = "sensitive-vault-name"
	publicKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	if _, err := service.PrepareDuressAlert(
		publicKey[:len(publicKey)-1],
		make([]byte, DuressAlertDeviceIDLength),
	); !errors.Is(err, ErrInvalidDuressAlertRecipient) {
		t.Fatalf("invalid recipient error = %v", err)
	}
	_, err = service.PrepareDuressAlert(
		publicKey[:],
		[]byte("device-id-secret!!"),
	)
	if !errors.Is(err, ErrInvalidDuressAlertDeviceID) {
		t.Fatalf("invalid device ID error = %v", err)
	}
	if strings.Contains(err.Error(), "sensitive-vault-name") ||
		strings.Contains(err.Error(), "device-id-secret!!") {
		t.Fatalf("error exposed caller or vault input: %v", err)
	}
}

func TestDuressAlertRejectsWrongKeyTamperingAndMalformedRecords(t *testing.T) {
	t.Parallel()
	service := NewVaultService(nil)
	service.state = domain.VaultUnlocked
	service.duress = true
	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wrongPublic, wrongPrivate, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(wrong): %v", err)
	}
	records, err := service.PrepareDuressAlert(
		publicKey[:],
		make([]byte, DuressAlertDeviceIDLength),
	)
	if err != nil {
		t.Fatalf("PrepareDuressAlert: %v", err)
	}
	sealed, err := parseDuressAlertWireRecord(records[0])
	if err != nil {
		t.Fatalf("parse record: %v", err)
	}
	if _, err := cryptography.OpenAnonymous(
		sealed,
		wrongPublic[:],
		wrongPrivate[:],
	); !errors.Is(err, cryptography.ErrAnonymousBoxAuthentication) {
		t.Fatalf("wrong receiver error = %v, want authentication failure", err)
	}

	mutated := append([]byte(nil), records[0]...)
	mutated[len(mutated)-1] ^= 0x80
	mutatedSealed, err := parseDuressAlertWireRecord(mutated)
	if err != nil {
		t.Fatalf("parse mutated record: %v", err)
	}
	if _, err := cryptography.OpenAnonymous(
		mutatedSealed,
		publicKey[:],
		privateKey[:],
	); !errors.Is(err, cryptography.ErrAnonymousBoxAuthentication) {
		t.Fatalf("mutated record error = %v, want authentication failure", err)
	}

	tests := []struct {
		name   string
		record []byte
		want   error
	}{
		{name: "truncated", record: records[0][:len(records[0])-1], want: ErrInvalidDuressAlertRecord},
		{name: "oversize", record: append(append([]byte(nil), records[0]...), 0), want: ErrInvalidDuressAlertRecord},
		{name: "bad magic", record: replaceAlertByte(records[0], 0, 'X'), want: ErrInvalidDuressAlertRecord},
		{name: "bad wire version", record: replaceAlertByte(records[0], 4, 2), want: ErrUnsupportedDuressAlertVersion},
		{name: "bad sealed length", record: replaceAlertByte(records[0], 6, 1), want: ErrInvalidDuressAlertRecord},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseDuressAlertWireRecord(test.record); !errors.Is(err, test.want) {
				t.Fatalf("parse error = %v, want %v", err, test.want)
			}
		})
	}

	plaintext, err := cryptography.OpenAnonymous(sealed, publicKey[:], privateKey[:])
	if err != nil {
		t.Fatalf("open valid record: %v", err)
	}
	plaintext[0] = 2
	if _, err := decodeDuressAlertPlaintext(plaintext); !errors.Is(
		err,
		ErrUnsupportedDuressAlertVersion,
	) {
		t.Fatalf("semantic version error = %v, want unsupported version", err)
	}
}

func openTestDuressAlert(
	t *testing.T,
	record []byte,
	publicKey, privateKey *[32]byte,
) decodedDuressAlert {
	t.Helper()
	sealed, err := parseDuressAlertWireRecord(record)
	if err != nil {
		t.Fatalf("parseDuressAlertWireRecord: %v", err)
	}
	if got := int(binary.BigEndian.Uint16(record[5:7])); got != len(sealed) {
		t.Fatalf("sealed length = %d, want %d", got, len(sealed))
	}
	plaintext, err := cryptography.OpenAnonymous(
		sealed,
		publicKey[:],
		privateKey[:],
	)
	if err != nil {
		t.Fatalf("OpenAnonymous: %v", err)
	}
	defer wipe(plaintext)
	decoded, err := decodeDuressAlertPlaintext(plaintext)
	if err != nil {
		t.Fatalf("decodeDuressAlertPlaintext: %v", err)
	}
	return decoded
}

func replaceAlertByte(record []byte, index int, value byte) []byte {
	clone := append([]byte(nil), record...)
	clone[index] = value
	return clone
}
