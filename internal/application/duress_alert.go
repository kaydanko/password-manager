package application

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"passwordmanager/internal/cryptography"
	"passwordmanager/internal/domain"
)

// Duress-alert protocol widths and versions are fixed for PMA1 version 1.
const (
	DuressAlertDeviceIDLength  = 16
	DuressAlertEventIDLength   = 16
	DuressAlertRecordVersion   = 1
	DuressAlertMaxRecordLength = duressAlertWireHeaderLength +
		cryptography.AnonymousBoxOverhead + duressAlertPlaintextLength

	duressAlertWireHeaderLength = 4 + 1 + 2
	duressAlertPlaintextLength  = 1 + 1 + 8 +
		DuressAlertEventIDLength + DuressAlertDeviceIDLength
)

var duressAlertMagic = [4]byte{'P', 'M', 'A', '1'}

// DuressAlertKind is the encrypted one-byte semantic record kind.
type DuressAlertKind uint8

const (
	DuressAlertKindCompromise DuressAlertKind = 1
	DuressAlertKindSOS        DuressAlertKind = 2
)

// DuressAlertRecords contains exactly two independently encrypted opaque wire
// records, ordered COMPROMISE then SOS.
type DuressAlertRecords [][]byte

var (
	ErrDuressAlertUnavailable      = errors.New("duress alert is unavailable")
	ErrInvalidDuressAlertRecipient = errors.New(
		"invalid duress alert recipient key",
	)
	ErrInvalidDuressAlertDeviceID = errors.New(
		"invalid duress alert device ID",
	)
	ErrDuressAlertPreparation        = errors.New("duress alert preparation failed")
	ErrInvalidDuressAlertRecord      = errors.New("invalid duress alert record")
	ErrUnsupportedDuressAlertVersion = errors.New(
		"unsupported duress alert version",
	)
)

// ValidateDuressAlertRecipientPublicKey is the presentation-safe boundary for
// anonymous-box recipient validation. It intentionally collapses every
// malformed or low-order key into one application error.
func ValidateDuressAlertRecipientPublicKey(recipientPublicKey []byte) error {
	if err := cryptography.ValidateAnonymousBoxPublicKey(recipientPublicKey); err != nil {
		return ErrInvalidDuressAlertRecipient
	}
	return nil
}

// PrepareDuressAlert creates two PMA1 ciphertext records only while the
// secondary vault is actively unlocked. It deliberately never reads the vault
// session, vault key, filename, or credential data.
func (service *VaultService) PrepareDuressAlert(
	recipientPublicKey, deviceID []byte,
) (DuressAlertRecords, error) {
	service.mu.Lock()
	defer service.mu.Unlock()

	if service.state != domain.VaultUnlocked || !service.duress {
		return nil, ErrDuressAlertUnavailable
	}
	if err := ValidateDuressAlertRecipientPublicKey(recipientPublicKey); err != nil {
		return nil, ErrInvalidDuressAlertRecipient
	}
	if len(deviceID) != DuressAlertDeviceIDLength {
		return nil, ErrInvalidDuressAlertDeviceID
	}

	var eventID [DuressAlertEventIDLength]byte
	if _, err := rand.Read(eventID[:]); err != nil {
		return nil, ErrDuressAlertPreparation
	}
	timestamp := service.now().UTC().Unix()

	compromise, err := sealDuressAlertRecord(
		DuressAlertKindCompromise,
		timestamp,
		eventID[:],
		deviceID,
		recipientPublicKey,
	)
	if err != nil {
		return nil, err
	}
	sos, err := sealDuressAlertRecord(
		DuressAlertKindSOS,
		timestamp,
		eventID[:],
		deviceID,
		recipientPublicKey,
	)
	if err != nil {
		return nil, err
	}
	return DuressAlertRecords{compromise, sos}, nil
}

func sealDuressAlertRecord(
	kind DuressAlertKind,
	timestamp int64,
	eventID, deviceID, recipientPublicKey []byte,
) ([]byte, error) {
	plaintext := make([]byte, duressAlertPlaintextLength)
	defer wipe(plaintext)
	plaintext[0] = DuressAlertRecordVersion
	plaintext[1] = byte(kind)
	binary.BigEndian.PutUint64(plaintext[2:10], uint64(timestamp))
	copy(plaintext[10:26], eventID)
	copy(plaintext[26:42], deviceID)

	sealed, err := cryptography.SealAnonymous(plaintext, recipientPublicKey)
	if err != nil || len(sealed) != cryptography.AnonymousBoxOverhead+len(plaintext) {
		return nil, ErrDuressAlertPreparation
	}

	record := make([]byte, duressAlertWireHeaderLength+len(sealed))
	copy(record[:4], duressAlertMagic[:])
	record[4] = DuressAlertRecordVersion
	binary.BigEndian.PutUint16(record[5:7], uint16(len(sealed)))
	copy(record[duressAlertWireHeaderLength:], sealed)
	return record, nil
}

func parseDuressAlertWireRecord(record []byte) ([]byte, error) {
	if len(record) != DuressAlertMaxRecordLength {
		return nil, ErrInvalidDuressAlertRecord
	}
	if string(record[:4]) != string(duressAlertMagic[:]) {
		return nil, ErrInvalidDuressAlertRecord
	}
	if record[4] != DuressAlertRecordVersion {
		return nil, ErrUnsupportedDuressAlertVersion
	}
	sealedLength := int(binary.BigEndian.Uint16(record[5:7]))
	if sealedLength != cryptography.AnonymousBoxOverhead+duressAlertPlaintextLength ||
		duressAlertWireHeaderLength+sealedLength != len(record) {
		return nil, ErrInvalidDuressAlertRecord
	}
	return record[duressAlertWireHeaderLength:], nil
}

type decodedDuressAlert struct {
	kind      DuressAlertKind
	timestamp int64
	eventID   [DuressAlertEventIDLength]byte
	deviceID  [DuressAlertDeviceIDLength]byte
}

func decodeDuressAlertPlaintext(plaintext []byte) (decodedDuressAlert, error) {
	var decoded decodedDuressAlert
	if len(plaintext) != duressAlertPlaintextLength {
		return decoded, ErrInvalidDuressAlertRecord
	}
	if plaintext[0] != DuressAlertRecordVersion {
		return decoded, ErrUnsupportedDuressAlertVersion
	}
	decoded.kind = DuressAlertKind(plaintext[1])
	if decoded.kind != DuressAlertKindCompromise &&
		decoded.kind != DuressAlertKindSOS {
		return decodedDuressAlert{}, ErrInvalidDuressAlertRecord
	}
	decoded.timestamp = int64(binary.BigEndian.Uint64(plaintext[2:10]))
	copy(decoded.eventID[:], plaintext[10:26])
	copy(decoded.deviceID[:], plaintext[26:42])
	return decoded, nil
}
