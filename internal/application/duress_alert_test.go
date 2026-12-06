package application

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"passwordmanager/internal/cryptography"
	"passwordmanager/internal/domain"
)

// testAlertReceiver is what a paired receiver keeps: its X25519 key pair and
// the pairing secret it handed to the sender together with the public key.
type testAlertReceiver struct {
	publicKey, privateKey, secret []byte
}

func newTestAlertReceiver(t *testing.T) testAlertReceiver {
	t.Helper()
	publicKey, privateKey, secret, err := cryptography.GenerateHPKEPSKReceiver()
	if err != nil {
		t.Fatalf("GenerateHPKEPSKReceiver: %v", err)
	}
	return testAlertReceiver{publicKey, privateKey, secret}
}

func (receiver testAlertReceiver) open(record []byte) ([]byte, error) {
	sealed, err := parseDuressAlertWireRecord(record)
	if err != nil {
		return nil, err
	}
	return cryptography.OpenHPKEPSK(
		sealed,
		receiver.privateKey,
		receiver.secret,
		duressAlertHPKEPSKID,
		duressAlertHPKEInfo,
		record[:duressAlertWireHeaderLength],
	)
}

func unlockedDuressService() *VaultService {
	service := NewVaultService(nil)
	service.state = domain.VaultUnlocked
	service.duress = true
	return service
}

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

	receiver := newTestAlertReceiver(t)
	deviceID := bytes.Repeat([]byte{0x5a}, DuressAlertDeviceIDLength)
	records, err := service.PrepareDuressAlert(
		receiver.publicKey, receiver.secret, deviceID,
	)
	if err != nil {
		t.Fatalf("PrepareDuressAlert: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("record count = %d, want exactly 2", len(records))
	}
	if bytes.Equal(records[0], records[1]) {
		t.Fatal("independently sealed records unexpectedly match")
	}

	compromise := openTestDuressAlert(t, records[0], receiver)
	sos := openTestDuressAlert(t, records[1], receiver)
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
	// PMA2 keeps PMA1's airtime: the HPKE overhead equals the anonymous box's.
	if DuressAlertMaxRecordLength != 97 {
		t.Fatalf("record length = %d, want 97", DuressAlertMaxRecordLength)
	}
	for index, record := range records {
		if len(record) != DuressAlertMaxRecordLength {
			t.Fatalf("record %d length = %d, want %d", index, len(record), DuressAlertMaxRecordLength)
		}
		if string(record[:4]) != "PMA2" || record[4] != 2 {
			t.Fatalf("record %d header = %q %d, want PMA2 version 2", index, record[:4], record[4])
		}
		for _, secret := range [][]byte{[]byte(secretMarker), receiver.secret} {
			if bytes.Contains(record, secret) {
				t.Fatalf("record %d exposed vault data or the pairing secret", index)
			}
		}
	}
}

// TestDuressAlertNeedsThePairingSecret is the quantum property in practice:
// someone who recovers the receiver's X25519 private key from a recording
// still cannot read the record without the pairing secret.
func TestDuressAlertNeedsThePairingSecret(t *testing.T) {
	t.Parallel()
	receiver := newTestAlertReceiver(t)
	other := newTestAlertReceiver(t)
	records, err := unlockedDuressService().PrepareDuressAlert(
		receiver.publicKey,
		receiver.secret,
		make([]byte, DuressAlertDeviceIDLength),
	)
	if err != nil {
		t.Fatalf("PrepareDuressAlert: %v", err)
	}

	keyOnly := testAlertReceiver{receiver.publicKey, receiver.privateKey, other.secret}
	secretOnly := testAlertReceiver{receiver.publicKey, other.privateKey, receiver.secret}
	for name, attacker := range map[string]testAlertReceiver{
		"private key without the secret": keyOnly,
		"secret without the private key": secretOnly,
	} {
		if _, err := attacker.open(records[0]); !errors.Is(
			err, cryptography.ErrHPKEAuthentication,
		) {
			t.Fatalf("%s opened the record: %v", name, err)
		}
	}
}

func TestPrepareDuressAlertRefusesPrimaryAndLockedServices(t *testing.T) {
	t.Parallel()
	receiver := newTestAlertReceiver(t)
	deviceID := make([]byte, DuressAlertDeviceIDLength)

	primary := NewVaultService(nil)
	primary.state = domain.VaultUnlocked
	if _, err := primary.PrepareDuressAlert(
		receiver.publicKey, receiver.secret, deviceID,
	); !errors.Is(err, ErrDuressAlertUnavailable) {
		t.Fatalf("primary service error = %v, want unavailable", err)
	}

	locked := NewVaultService(nil)
	locked.duress = true
	if _, err := locked.PrepareDuressAlert(
		receiver.publicKey, receiver.secret, deviceID,
	); !errors.Is(err, ErrDuressAlertUnavailable) {
		t.Fatalf("locked service error = %v, want unavailable", err)
	}
}

func TestPrepareDuressAlertValidatesInputsWithSecretFreeErrors(t *testing.T) {
	t.Parallel()
	service := unlockedDuressService()
	service.name = "sensitive-vault-name"
	receiver := newTestAlertReceiver(t)
	deviceID := make([]byte, DuressAlertDeviceIDLength)

	if _, err := service.PrepareDuressAlert(
		receiver.publicKey[:len(receiver.publicKey)-1], receiver.secret, deviceID,
	); !errors.Is(err, ErrInvalidDuressAlertRecipient) {
		t.Fatalf("invalid recipient error = %v", err)
	}
	if _, err := service.PrepareDuressAlert(
		make([]byte, DuressAlertRecipientPublicKeyLength), receiver.secret, deviceID,
	); !errors.Is(err, ErrInvalidDuressAlertRecipient) {
		t.Fatalf("low-order recipient error = %v", err)
	}
	for name, secret := range map[string][]byte{
		"missing":  nil,
		"short":    receiver.secret[:31],
		"all zero": make([]byte, DuressAlertPairingSecretLength),
	} {
		if _, err := service.PrepareDuressAlert(
			receiver.publicKey, secret, deviceID,
		); !errors.Is(err, ErrInvalidDuressAlertPairingSecret) {
			t.Fatalf("%s secret error = %v", name, err)
		}
	}
	_, err := service.PrepareDuressAlert(
		receiver.publicKey,
		receiver.secret,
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
	receiver := newTestAlertReceiver(t)
	wrong := newTestAlertReceiver(t)
	records, err := unlockedDuressService().PrepareDuressAlert(
		receiver.publicKey,
		receiver.secret,
		make([]byte, DuressAlertDeviceIDLength),
	)
	if err != nil {
		t.Fatalf("PrepareDuressAlert: %v", err)
	}
	if _, err := wrong.open(records[0]); !errors.Is(
		err, cryptography.ErrHPKEAuthentication,
	) {
		t.Fatalf("wrong receiver error = %v, want authentication failure", err)
	}

	mutated := append([]byte(nil), records[0]...)
	mutated[len(mutated)-1] ^= 0x80
	if _, err := receiver.open(mutated); !errors.Is(
		err, cryptography.ErrHPKEAuthentication,
	) {
		t.Fatalf("mutated record error = %v, want authentication failure", err)
	}

	// The header is authenticated: a record relabelled with another header
	// fails the tag even though the sealed bytes are untouched.
	sealed, err := parseDuressAlertWireRecord(records[0])
	if err != nil {
		t.Fatalf("parse record: %v", err)
	}
	relabelled := append([]byte(nil), records[0][:duressAlertWireHeaderLength]...)
	relabelled[3] = '1'
	if _, err := cryptography.OpenHPKEPSK(
		sealed,
		receiver.privateKey,
		receiver.secret,
		duressAlertHPKEPSKID,
		duressAlertHPKEInfo,
		relabelled,
	); !errors.Is(err, cryptography.ErrHPKEAuthentication) {
		t.Fatalf("relabelled header error = %v, want authentication failure", err)
	}

	tests := []struct {
		name   string
		record []byte
		want   error
	}{
		{name: "truncated", record: records[0][:len(records[0])-1], want: ErrInvalidDuressAlertRecord},
		{name: "oversize", record: append(append([]byte(nil), records[0]...), 0), want: ErrInvalidDuressAlertRecord},
		{name: "bad magic", record: replaceAlertByte(records[0], 0, 'X'), want: ErrInvalidDuressAlertRecord},
		{name: "PMA1 magic", record: replaceAlertByte(records[0], 3, '1'), want: ErrInvalidDuressAlertRecord},
		{name: "bad wire version", record: replaceAlertByte(records[0], 4, 1), want: ErrUnsupportedDuressAlertVersion},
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

	plaintext, err := receiver.open(records[0])
	if err != nil {
		t.Fatalf("open valid record: %v", err)
	}
	plaintext[0] = 1
	if _, err := decodeDuressAlertPlaintext(plaintext); !errors.Is(
		err,
		ErrUnsupportedDuressAlertVersion,
	) {
		t.Fatalf("semantic version error = %v, want unsupported version", err)
	}
}

func TestValidateDuressAlertPairingSeparatesKeyAndSecretErrors(t *testing.T) {
	t.Parallel()
	receiver := newTestAlertReceiver(t)
	if err := ValidateDuressAlertPairing(receiver.publicKey, receiver.secret); err != nil {
		t.Fatalf("valid pairing: %v", err)
	}
	if err := ValidateDuressAlertPairing(
		receiver.publicKey[:16], receiver.secret,
	); !errors.Is(err, ErrInvalidDuressAlertRecipient) {
		t.Fatalf("bad key error = %v", err)
	}
	if err := ValidateDuressAlertPairing(
		receiver.publicKey, receiver.secret[:16],
	); !errors.Is(err, ErrInvalidDuressAlertPairingSecret) {
		t.Fatalf("bad secret error = %v", err)
	}
}

func openTestDuressAlert(
	t *testing.T,
	record []byte,
	receiver testAlertReceiver,
) decodedDuressAlert {
	t.Helper()
	sealed, err := parseDuressAlertWireRecord(record)
	if err != nil {
		t.Fatalf("parseDuressAlertWireRecord: %v", err)
	}
	if got := int(binary.BigEndian.Uint16(record[5:7])); got != len(sealed) {
		t.Fatalf("sealed length = %d, want %d", got, len(sealed))
	}
	plaintext, err := receiver.open(record)
	if err != nil {
		t.Fatalf("open record: %v", err)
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
