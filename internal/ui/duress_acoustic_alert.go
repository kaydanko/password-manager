package ui

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	appservice "passwordmanager/internal/application"
)

const (
	preferenceDuressAcousticAlertEnabled     = "security.duress_acoustic_alert.enabled"
	preferenceDuressAcousticAlertPairingCode = "security.duress_acoustic_alert.pairing_code"
	preferenceDuressAcousticAlertDeviceID    = "security.duress_acoustic_alert.device_id"
	// PMA1 stored only the receiver's public key. PMA2 receivers need the
	// pairing secret as well, so a PMA1 pairing cannot be carried over: it is
	// removed and the person is asked to pair again.
	preferenceDuressAcousticAlertLegacyPublicKey = "security.duress_acoustic_alert.public_key"

	duressAcousticAlertInvalidEncoding = "enter the receiver's pairing code (Base64URL)"
	duressAcousticAlertInvalidLength   = "a pairing code is 86 characters and decodes to exactly 64 bytes"
	duressAcousticAlertLegacyKey       = "this is a PMA1 listener public key; PMA2 receivers show an 86-character pairing code"
	duressAcousticAlertInvalidKey      = "the pairing code holds an invalid receiver key"
	duressAcousticAlertInvalidSecret   = "the pairing code holds an unusable secret"
	duressAcousticAlertMissingPairing  = "pair a receiver before enabling alerts"
	duressAcousticAlertRandomFailure   = "could not create a device ID; try again"
	duressAcousticAlertRepairNeeded    = "Alerts now use a pairing code with a shared secret. Pair the receiver again; the old pairing was removed."

	pairingCodeRawBase64URLLength        = 86
	pairingCodePaddedBase64URLLength     = 88
	legacyPublicKeyRawBase64URLLength    = 43
	legacyPublicKeyPaddedBase64URLLength = 44
	deviceIDRawBase64URLLength           = 22
	deviceIDPaddedBase64URLLength        = 24
)

var (
	errDuressAcousticAlertUnavailable = errors.New(
		"acoustic alert settings are unavailable",
	)
	errUnexpectedBase64URLLength = errors.New(
		"unexpected Base64URL length",
	)
)

// DuressAcousticAlertConfig is the validated pairing snapshot consumed by the
// exit integration. PairingSecret is a secret: it is what keeps a recorded
// alert unreadable to someone who later breaks X25519. The snapshot never
// contains the receiver's private key or any vault material, and callers wipe
// it after use.
type DuressAcousticAlertConfig struct {
	ListenerPublicKey [32]byte
	PairingSecret     [32]byte
	DeviceID          [16]byte
}

func (config *DuressAcousticAlertConfig) wipe() {
	for index := range config.PairingSecret {
		config.PairingSecret[index] = 0
	}
}

func decodeBase64URLExact(
	value string,
	rawLength, paddedLength, decodedLength int,
) ([]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, errors.New(duressAcousticAlertInvalidEncoding)
	}
	var encoding *base64.Encoding
	switch len(value) {
	case rawLength:
		encoding = base64.RawURLEncoding.Strict()
	case paddedLength:
		encoding = base64.URLEncoding.Strict()
	default:
		return nil, errUnexpectedBase64URLLength
	}
	decoded, err := encoding.DecodeString(value)
	if err != nil {
		return nil, errors.New(duressAcousticAlertInvalidEncoding)
	}
	if len(decoded) != decodedLength {
		return nil, errUnexpectedBase64URLLength
	}
	return decoded, nil
}

// parsePairingCode splits a receiver's pairing code, Base64URL of its X25519
// public key followed by the 32-byte pairing secret, and returns the
// canonical unpadded form for storage.
func parsePairingCode(value string) (
	publicKey, secret [32]byte,
	canonical string,
	err error,
) {
	trimmed := strings.TrimSpace(value)
	if len(trimmed) == legacyPublicKeyRawBase64URLLength ||
		len(trimmed) == legacyPublicKeyPaddedBase64URLLength {
		return publicKey, secret, "", errors.New(duressAcousticAlertLegacyKey)
	}
	decoded, err := decodeBase64URLExact(
		trimmed,
		pairingCodeRawBase64URLLength,
		pairingCodePaddedBase64URLLength,
		len(publicKey)+len(secret),
	)
	if err != nil {
		if errors.Is(err, errUnexpectedBase64URLLength) {
			return publicKey, secret, "", errors.New(duressAcousticAlertInvalidLength)
		}
		return publicKey, secret, "", err
	}
	defer wipe(decoded)
	copy(publicKey[:], decoded[:32])
	copy(secret[:], decoded[32:])
	return publicKey, secret, base64.RawURLEncoding.EncodeToString(decoded), nil
}

func parseDeviceID(value string) ([16]byte, bool) {
	var deviceID [16]byte
	decoded, err := decodeBase64URLExact(
		value,
		deviceIDRawBase64URLLength,
		deviceIDPaddedBase64URLLength,
		len(deviceID),
	)
	if err != nil {
		return deviceID, false
	}
	copy(deviceID[:], decoded)
	return deviceID, true
}

func (application *Application) storedDuressAcousticAlertPairing() (
	DuressAcousticAlertConfig,
	bool,
) {
	var config DuressAcousticAlertConfig
	publicKey, secret, _, err := parsePairingCode(
		application.preferences.String(preferenceDuressAcousticAlertPairingCode),
	)
	if err != nil {
		return config, false
	}
	if application.controller == nil ||
		application.controller.ValidateDuressAlertPairing(
			publicKey[:], secret[:],
		) != nil {
		return config, false
	}
	deviceID, ok := parseDeviceID(
		application.preferences.String(preferenceDuressAcousticAlertDeviceID),
	)
	if !ok {
		return config, false
	}
	config.ListenerPublicKey = publicKey
	config.PairingSecret = secret
	config.DeviceID = deviceID
	return config, true
}

// DuressAcousticAlertConfig returns only a completely validated, enabled
// pairing. It intentionally remains readable by internal exit handling during
// a duress session; the card is concealed there, while corrupt preferences are
// a silent opt-out that cannot disclose configuration errors to a coerced user.
func (application *Application) DuressAcousticAlertConfig() (
	DuressAcousticAlertConfig,
	bool,
) {
	var config DuressAcousticAlertConfig
	if !application.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
		return config, false
	}
	return application.storedDuressAcousticAlertPairing()
}

func (application *Application) pairDuressAcousticAlert(
	pairingCode string,
	random io.Reader,
) error {
	if application.controller.IsDuressSession() {
		return errDuressAcousticAlertUnavailable
	}
	publicKey, secret, canonicalCode, err := parsePairingCode(pairingCode)
	if err != nil {
		return err
	}
	defer wipe(secret[:])
	if err := application.controller.ValidateDuressAlertPairing(
		publicKey[:], secret[:],
	); err != nil {
		if errors.Is(err, appservice.ErrInvalidDuressAlertPairingSecret) {
			return errors.New(duressAcousticAlertInvalidSecret)
		}
		return errors.New(duressAcousticAlertInvalidKey)
	}
	var deviceID [16]byte
	if _, err := io.ReadFull(random, deviceID[:]); err != nil {
		return errors.New(duressAcousticAlertRandomFailure)
	}

	// Disable first so a preference listener can never observe an enabled
	// pairing made from one new value and one stale value.
	application.preferences.SetBool(preferenceDuressAcousticAlertEnabled, false)
	application.preferences.RemoveValue(preferenceDuressAcousticAlertLegacyPublicKey)
	application.preferences.SetString(
		preferenceDuressAcousticAlertPairingCode,
		canonicalCode,
	)
	application.preferences.SetString(
		preferenceDuressAcousticAlertDeviceID,
		base64.RawURLEncoding.EncodeToString(deviceID[:]),
	)
	application.preferences.SetBool(preferenceDuressAcousticAlertEnabled, true)
	return nil
}

func (application *Application) setDuressAcousticAlertEnabled(enabled bool) error {
	if application.controller.IsDuressSession() {
		return errDuressAcousticAlertUnavailable
	}
	if enabled {
		if _, ok := application.storedDuressAcousticAlertPairing(); !ok {
			return errors.New(duressAcousticAlertMissingPairing)
		}
	}
	application.preferences.SetBool(preferenceDuressAcousticAlertEnabled, enabled)
	return nil
}

// retireLegacyDuressAcousticAlertPairing removes a PMA1 pairing, which held
// only a public key and cannot produce PMA2 records. It reports whether one
// was found, so the card can say why the receiver must be paired again. It
// runs only from the card, which exists only in the primary vault.
func (application *Application) retireLegacyDuressAcousticAlertPairing() bool {
	if application.preferences.String(
		preferenceDuressAcousticAlertLegacyPublicKey,
	) == "" {
		return false
	}
	application.preferences.RemoveValue(preferenceDuressAcousticAlertLegacyPublicKey)
	if application.preferences.String(
		preferenceDuressAcousticAlertPairingCode,
	) == "" {
		application.preferences.SetBool(preferenceDuressAcousticAlertEnabled, false)
		return true
	}
	return false
}

func (application *Application) duressAcousticAlertCard() fyne.CanvasObject {
	palette := application.palette
	repairNeeded := application.retireLegacyDuressAcousticAlertPairing()
	// The pairing code carries a secret, so it is masked, never shown again
	// once stored, and wiped with the other screen secrets on lock.
	pairingCode := widget.NewPasswordEntry()
	pairingCode.SetPlaceHolder("Receiver pairing code (Base64URL)")
	application.ownScreenSecrets([]*widget.Entry{pairingCode}, nil)

	status := newStatusLine("", settingsColumnWidth-40)
	pair := widget.NewButtonWithIcon("Pair receiver", theme.ConfirmIcon(), nil)
	enable := widget.NewButton("Enable alerts", nil)
	disable := widget.NewButton("Disable alerts", nil)

	refresh := func(message string) {
		_, paired := application.storedDuressAcousticAlertPairing()
		enabled := paired && application.preferences.Bool(
			preferenceDuressAcousticAlertEnabled,
		)
		if paired {
			pair.SetText("Re-pair receiver")
			enable.Enable()
			disable.Enable()
			if message == "" && enabled {
				message = "Receiver paired. Acoustic alerts are enabled."
			}
			if message == "" && !enabled {
				message = "Receiver paired. Acoustic alerts are disabled."
			}
		} else {
			pair.SetText("Pair receiver")
			enable.Disable()
			disable.Disable()
			if message == "" {
				message = "No receiver is paired."
			}
		}
		if enabled {
			enable.Disable()
		} else if paired {
			disable.Disable()
		}
		status.SetText(message)
	}

	pair.OnTapped = func() {
		application.touch()
		err := application.pairDuressAcousticAlert(pairingCode.Text, rand.Reader)
		pairingCode.SetText("")
		if err != nil {
			refresh(err.Error())
			return
		}
		refresh("Receiver paired with a fresh device ID. Acoustic alerts are enabled.")
	}
	enable.OnTapped = func() {
		application.touch()
		if err := application.setDuressAcousticAlertEnabled(true); err != nil {
			refresh(err.Error())
			return
		}
		refresh("Acoustic alerts enabled.")
	}
	disable.OnTapped = func() {
		application.touch()
		if err := application.setDuressAcousticAlertEnabled(false); err != nil {
			refresh(err.Error())
			return
		}
		refresh("Acoustic alerts disabled. The receiver pairing is retained.")
	}
	if repairNeeded {
		refresh(duressAcousticAlertRepairNeeded)
	} else {
		refresh("")
	}

	content := container.New(
		layout.NewCustomPaddedVBoxLayout(9),
		boldText(palette, "Acoustic duress alert"),
		paragraph(
			"Pair a compatible receiver that is already installed, running, "+
				"and listening. Type or paste the pairing code it shows. The code "+
				"is a secret: take it only from the receiver's own screen, and "+
				"never send it through chat or email.",
		),
		paragraph(
			"When the duress vault is locked or the app closes while it is "+
				"open, the app attempts a short audible FSK sound. Playback is "+
				"best effort: mute, audio routing, distance, noise, or receiver "+
				"state can prevent delivery. Delivery is not guaranteed.",
		),
		paragraph(
			"Each alert is encrypted to the receiver's key and the shared "+
				"secret together (HPKE, RFC 9180). A recording stays unreadable "+
				"to anyone who later breaks the public-key part, for example with "+
				"a quantum computer, unless they also have the pairing code. "+
				"Only a holder of the code can make an alert the receiver "+
				"accepts, but a recorded alert can be replayed, and the receiver "+
				"cannot tell which paired device sent it.",
		),
		captionText(palette, "Pairing code · Base64URL · 64 bytes"),
		pairingCode,
		status.label,
		pair,
		enable,
		disable,
	)
	status.bind(content)
	return cardSurface(palette, radiusCard, content)
}
