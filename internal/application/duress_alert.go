package application

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"passwordmanager/internal/cryptography"
	"passwordmanager/internal/domain"
)

// Duress-alert protocol widths and versions are fixed for PMA2 version 2.
// PMA2 replaced PMA1's NaCl anonymous box with HPKE in PSK mode (RFC 9180)
// at the same 48-byte overhead, so a record is still 97 bytes long.
const (
	DuressAlertDeviceIDLength           = 16
	DuressAlertEventIDLength            = 16
	DuressAlertRecipientPublicKeyLength = cryptography.HPKEPSKPublicKeyLength
	DuressAlertPairingSecretLength      = cryptography.HPKEPSKSecretLength
	DuressAlertRecordVersion            = 2
	DuressAlertMaxRecordLength          = duressAlertWireHeaderLength +
		cryptography.HPKEPSKOverhead + duressAlertPlaintextLength

	duressAlertWireHeaderLength = 4 + 1 + 2
	duressAlertPlaintextLength  = 1 + 1 + 8 +
		DuressAlertEventIDLength + DuressAlertDeviceIDLength
)

var duressAlertMagic = [4]byte{'P', 'M', 'A', '2'}

// HPKE context labels. They are public protocol constants that a receiver
// passes back unchanged; they only separate PMA2 keys from any other use of
// the same receiver key or pairing secret.
var (
	duressAlertHPKEInfo  = []byte("passwordmanager PMA2 duress alert")
	duressAlertHPKEPSKID = []byte("passwordmanager PMA2 pairing secret")
)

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
	ErrInvalidDuressAlertPairingSecret = errors.New(
		"invalid duress alert pairing secret",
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

// ValidateDuressAlertPairing is the presentation-safe boundary for checking a
// receiver's pairing values. It collapses every malformed or low-order key
// into one error and every unusable secret into another.
func ValidateDuressAlertPairing(recipientPublicKey, pairingSecret []byte) error {
	switch cryptography.ValidateHPKEPSKPairing(recipientPublicKey, pairingSecret) {
	case nil:
		return nil
	case cryptography.ErrInvalidHPKESecret:
		return ErrInvalidDuressAlertPairingSecret
	default:
		return ErrInvalidDuressAlertRecipient
	}
}

// PrepareDuressAlert creates two PMA2 ciphertext records only while the
// secondary vault is actively unlocked. It deliberately never reads the vault
// session, vault key, filename, or credential data.
func (service *VaultService) PrepareDuressAlert(
	recipientPublicKey, pairingSecret, deviceID []byte,
) (DuressAlertRecords, error) {
	service.mu.Lock()
	defer service.mu.Unlock()

	if service.state != domain.VaultUnlocked || !service.duress {
		return nil, ErrDuressAlertUnavailable
	}
	if err := ValidateDuressAlertPairing(recipientPublicKey, pairingSecret); err != nil {
		return nil, err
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
		pairingSecret,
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
		pairingSecret,
	)
	if err != nil {
		return nil, err
	}
	return DuressAlertRecords{compromise, sos}, nil
}

func sealDuressAlertRecord(
	kind DuressAlertKind,
	timestamp int64,
	eventID, deviceID, recipientPublicKey, pairingSecret []byte,
) ([]byte, error) {
	plaintext := make([]byte, duressAlertPlaintextLength)
	defer wipe(plaintext)
	plaintext[0] = DuressAlertRecordVersion
	plaintext[1] = byte(kind)
	binary.BigEndian.PutUint64(plaintext[2:10], uint64(timestamp))
	copy(plaintext[10:26], eventID)
	copy(plaintext[26:42], deviceID)

	header := duressAlertWireHeader()
	// The header is the HPKE associated data, so a receiver that checks the
	// tag also knows the magic, version and length were not altered.
	sealed, err := cryptography.SealHPKEPSK(
		plaintext,
		recipientPublicKey,
		pairingSecret,
		duressAlertHPKEPSKID,
		duressAlertHPKEInfo,
		header,
	)
	if err != nil || len(sealed) != cryptography.HPKEPSKOverhead+len(plaintext) {
		return nil, ErrDuressAlertPreparation
	}

	record := make([]byte, 0, duressAlertWireHeaderLength+len(sealed))
	record = append(record, header...)
	record = append(record, sealed...)
	return record, nil
}

func duressAlertWireHeader() []byte {
	header := make([]byte, duressAlertWireHeaderLength)
	copy(header[:4], duressAlertMagic[:])
	header[4] = DuressAlertRecordVersion
	binary.BigEndian.PutUint16(
		header[5:7],
		uint16(cryptography.HPKEPSKOverhead+duressAlertPlaintextLength),
	)
	return header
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
	if sealedLength != cryptography.HPKEPSKOverhead+duressAlertPlaintextLength ||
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
