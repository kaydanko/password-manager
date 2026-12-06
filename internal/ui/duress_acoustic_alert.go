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
)

const (
	preferenceDuressAcousticAlertEnabled   = "security.duress_acoustic_alert.enabled"
	preferenceDuressAcousticAlertPublicKey = "security.duress_acoustic_alert.public_key"
	preferenceDuressAcousticAlertDeviceID  = "security.duress_acoustic_alert.device_id"

	duressAcousticAlertInvalidEncoding = "enter a valid Base64URL listener public key"
	duressAcousticAlertInvalidLength   = "listener public key must decode to exactly 32 bytes"
	duressAcousticAlertInvalidKey      = "enter a valid listener public key"
	duressAcousticAlertMissingPairing  = "pair a listener before enabling alerts"
	duressAcousticAlertRandomFailure   = "could not create a device ID; try again"

	listenerPublicKeyRawBase64URLLength    = 43
	listenerPublicKeyPaddedBase64URLLength = 44
	deviceIDRawBase64URLLength             = 22
	deviceIDPaddedBase64URLLength          = 24
)

var (
	errDuressAcousticAlertUnavailable = errors.New(
		"acoustic alert settings are unavailable",
	)
	errUnexpectedBase64URLLength = errors.New(
		"unexpected Base64URL length",
	)
)

// DuressAcousticAlertConfig is the validated, non-secret pairing snapshot
// consumed by the exit integration. It deliberately cannot contain a receiver
// private key, a symmetric key, or any vault material.
type DuressAcousticAlertConfig struct {
	ListenerPublicKey [32]byte
	DeviceID          [16]byte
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

func parseListenerPublicKey(value string) ([32]byte, string, error) {
	var publicKey [32]byte
	decoded, err := decodeBase64URLExact(
		value,
		listenerPublicKeyRawBase64URLLength,
		listenerPublicKeyPaddedBase64URLLength,
		len(publicKey),
	)
	if err != nil {
		if errors.Is(err, errUnexpectedBase64URLLength) {
			return publicKey, "", errors.New(duressAcousticAlertInvalidLength)
		}
		return publicKey, "", err
	}
	copy(publicKey[:], decoded)
	return publicKey, base64.RawURLEncoding.EncodeToString(publicKey[:]), nil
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
	publicKey, _, err := parseListenerPublicKey(
		application.preferences.String(preferenceDuressAcousticAlertPublicKey),
	)
	if err != nil {
		return config, false
	}
	if application.controller == nil ||
		application.controller.ValidateDuressAlertRecipientPublicKey(
			publicKey[:],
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
	encodedPublicKey string,
	random io.Reader,
) error {
	if application.controller.IsDuressSession() {
		return errDuressAcousticAlertUnavailable
	}
	publicKey, canonicalPublicKey, err := parseListenerPublicKey(encodedPublicKey)
	if err != nil {
		return err
	}
	if err := application.controller.ValidateDuressAlertRecipientPublicKey(
		publicKey[:],
	); err != nil {
		return errors.New(duressAcousticAlertInvalidKey)
	}
	var deviceID [16]byte
	if _, err := io.ReadFull(random, deviceID[:]); err != nil {
		return errors.New(duressAcousticAlertRandomFailure)
	}

	// Disable first so a preference listener can never observe an enabled
	// pairing made from one new value and one stale value.
	application.preferences.SetBool(preferenceDuressAcousticAlertEnabled, false)
	application.preferences.SetString(
		preferenceDuressAcousticAlertPublicKey,
		canonicalPublicKey,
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

func (application *Application) duressAcousticAlertCard() fyne.CanvasObject {
	palette := application.palette
	publicKey := widget.NewEntry()
	publicKey.SetPlaceHolder("Listener public key (Base64URL)")
	publicKey.SetText(strings.TrimSpace(application.preferences.String(
		preferenceDuressAcousticAlertPublicKey,
	)))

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
		if err := application.pairDuressAcousticAlert(publicKey.Text, rand.Reader); err != nil {
			refresh(err.Error())
			return
		}
		publicKey.SetText(application.preferences.String(
			preferenceDuressAcousticAlertPublicKey,
		))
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
	refresh("")

	content := container.New(
		layout.NewCustomPaddedVBoxLayout(9),
		boldText(palette, "Acoustic duress alert"),
		paragraph(
			"Pair a compatible receiver that is already installed, running, "+
				"and listening. Only paste its public key here—never a private, "+
				"symmetric, or vault key.",
		),
		paragraph(
			"When the duress vault is locked or the app closes while it is "+
				"open, the app attempts a short audible FSK sound. Playback is "+
				"best effort: mute, audio routing, distance, noise, or receiver "+
				"state can prevent delivery. Delivery is not guaranteed.",
		),
		paragraph(
			"Anonymous encryption protects the alert for the paired receiver. "+
				"The sender is anonymous and is not cryptographically authenticated.",
		),
		captionText(palette, "Listener public key · Base64URL · 32 bytes"),
		publicKey,
		status.label,
		pair,
		enable,
		disable,
	)
	status.bind(content)
	return cardSurface(palette, radiusCard, content)
}
