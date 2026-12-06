package ui

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/widget"
)

func listenerPublicKeyFixture() ([32]byte, string) {
	var publicKey [32]byte
	for index := range publicKey {
		publicKey[index] = byte(index + 1)
	}
	return publicKey, base64.RawURLEncoding.EncodeToString(publicKey[:])
}

func pairAlertFixture(t *testing.T, shell *Application, fill byte) {
	t.Helper()
	_, encoded := listenerPublicKeyFixture()
	if err := shell.pairDuressAcousticAlert(
		encoded,
		bytes.NewReader(bytes.Repeat([]byte{fill}, 16)),
	); err != nil {
		t.Fatalf("pair acoustic alert: %v", err)
	}
}

func renderedObjectText(root fyne.CanvasObject) string {
	var rendered strings.Builder
	walkObjects(root, func(object fyne.CanvasObject) {
		switch typed := object.(type) {
		case *widget.Label:
			rendered.WriteString(typed.Text)
			rendered.WriteByte(' ')
		case *canvas.Text:
			rendered.WriteString(typed.Text)
			rendered.WriteByte(' ')
		}
	})
	return rendered.String()
}

func TestDuressAcousticAlertPreferenceRoundTrip(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	publicKey, canonical := listenerPublicKeyFixture()
	padded := base64.URLEncoding.EncodeToString(publicKey[:])
	deviceBytes := bytes.Repeat([]byte{0xa5}, 16)

	if err := shell.pairDuressAcousticAlert(
		"  "+padded+"\n",
		bytes.NewReader(deviceBytes),
	); err != nil {
		t.Fatalf("pair acoustic alert: %v", err)
	}
	if got := shell.preferences.String(
		preferenceDuressAcousticAlertPublicKey,
	); got != canonical {
		t.Fatalf("stored public key = %q, want canonical %q", got, canonical)
	}
	if got := shell.preferences.String(
		preferenceDuressAcousticAlertDeviceID,
	); got != base64.RawURLEncoding.EncodeToString(deviceBytes) {
		t.Fatalf("stored device ID = %q", got)
	}
	if !shell.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
		t.Fatal("new pairing was not enabled")
	}

	config, ok := shell.DuressAcousticAlertConfig()
	if !ok {
		t.Fatal("validated enabled pairing was not returned")
	}
	if config.ListenerPublicKey != publicKey {
		t.Fatal("round-trip changed listener public key")
	}
	if !bytes.Equal(config.DeviceID[:], deviceBytes) {
		t.Fatalf("round-trip device ID = %x, want %x", config.DeviceID, deviceBytes)
	}
	shell.preferences.SetString(
		preferenceDuressAcousticAlertDeviceID,
		base64.URLEncoding.EncodeToString(deviceBytes),
	)
	config, ok = shell.DuressAcousticAlertConfig()
	if !ok || !bytes.Equal(config.DeviceID[:], deviceBytes) {
		t.Fatal("padded 24-character device ID did not round-trip")
	}
}

func TestDuressAcousticAlertRejectsInvalidPublicKey(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	tests := []struct {
		name  string
		value string
		want  string
	}{
		{
			name:  "base64",
			value: strings.Repeat("A", listenerPublicKeyRawBase64URLLength-1) + "!",
			want:  duressAcousticAlertInvalidEncoding,
		},
		{
			name:  "length",
			value: base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
			want:  duressAcousticAlertInvalidLength,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := shell.pairDuressAcousticAlert(
				test.value,
				bytes.NewReader(make([]byte, 16)),
			)
			if err == nil || err.Error() != test.want {
				t.Fatalf("error = %v, want stable copy %q", err, test.want)
			}
			if shell.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
				t.Fatal("invalid public key enabled acoustic alerts")
			}
			if got := shell.preferences.String(
				preferenceDuressAcousticAlertPublicKey,
			); got != "" {
				t.Fatalf("invalid public key was persisted as %q", got)
			}
		})
	}
}

func TestDuressAcousticAlertRejectsLowOrderPublicKeyAtPairing(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	tests := []struct {
		name      string
		publicKey [32]byte
	}{
		{name: "all zero"},
		{name: "one", publicKey: [32]byte{1}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded := base64.RawURLEncoding.EncodeToString(test.publicKey[:])
			err := shell.pairDuressAcousticAlert(
				encoded,
				bytes.NewReader(make([]byte, 16)),
			)
			if err == nil || err.Error() != duressAcousticAlertInvalidKey {
				t.Fatalf(
					"pairing error = %v, want stable copy %q",
					err,
					duressAcousticAlertInvalidKey,
				)
			}
			if shell.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
				t.Fatal("low-order public key enabled acoustic alerts")
			}
			if got := shell.preferences.String(
				preferenceDuressAcousticAlertPublicKey,
			); got != "" {
				t.Fatalf("low-order public key was persisted as %q", got)
			}
		})
	}
}

func TestDuressAcousticAlertRejectsUnexpectedEncodedLengthBeforeDecode(
	t *testing.T,
) {
	hugeCorruptPreference := strings.Repeat("A", 1<<20) + "!"
	_, _, err := parseListenerPublicKey(hugeCorruptPreference)
	if err == nil || err.Error() != duressAcousticAlertInvalidLength {
		t.Fatalf(
			"parse error = %v, want encoded-width rejection %q",
			err,
			duressAcousticAlertInvalidLength,
		)
	}
}

func TestDuressAcousticAlertConfigRejectsCorruptPreferences(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	shell.preferences.SetBool(preferenceDuressAcousticAlertEnabled, true)
	shell.preferences.SetString(preferenceDuressAcousticAlertDeviceID,
		base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
	)

	for _, value := range []string{
		"not/base64+url",
		base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
		base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	} {
		shell.preferences.SetString(preferenceDuressAcousticAlertPublicKey, value)
		if _, ok := shell.DuressAcousticAlertConfig(); ok {
			t.Fatalf("corrupt stored public key %q returned an enabled config", value)
		}
	}
}

func TestHugeCorruptDuressAcousticPreferenceSilentlyOptsOutAndLocks(
	t *testing.T,
) {
	shell, service, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	shell.preferences.SetString(
		preferenceDuressAcousticAlertPublicKey,
		strings.Repeat("A", 1<<20)+"!",
	)

	if _, ok := shell.DuressAcousticAlertConfig(); ok {
		t.Fatal("huge corrupt preference returned an enabled alert config")
	}
	prepareCalls := 0
	service.onPrepareAlert = func() { prepareCalls++ }
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)

	shell.manualLock()

	if prepareCalls != 0 {
		t.Fatalf("corrupt preference caused %d prepare calls", prepareCalls)
	}
	if emitter.callCount() != 0 {
		t.Fatalf("corrupt preference emitted %d alerts", emitter.callCount())
	}
	if service.duressSession {
		t.Fatal("manual lock did not lock the duress vault")
	}
}

func TestDuressAcousticAlertCannotEnableWithoutPairing(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	err := shell.setDuressAcousticAlertEnabled(true)
	if err == nil || err.Error() != duressAcousticAlertMissingPairing {
		t.Fatalf("error = %v, want stable copy %q", err, duressAcousticAlertMissingPairing)
	}
	if shell.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
		t.Fatal("missing pairing was enabled")
	}
}

func TestDuressAcousticAlertDisableAndEnable(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	pairAlertFixture(t, shell, 0x11)
	before, ok := shell.DuressAcousticAlertConfig()
	if !ok {
		t.Fatal("paired alert was not enabled")
	}

	if err := shell.setDuressAcousticAlertEnabled(false); err != nil {
		t.Fatalf("disable acoustic alert: %v", err)
	}
	if _, ok := shell.DuressAcousticAlertConfig(); ok {
		t.Fatal("disabled acoustic alert returned an enabled config")
	}
	if _, paired := shell.storedDuressAcousticAlertPairing(); !paired {
		t.Fatal("disabling discarded the receiver pairing")
	}
	if err := shell.setDuressAcousticAlertEnabled(true); err != nil {
		t.Fatalf("re-enable acoustic alert: %v", err)
	}
	after, ok := shell.DuressAcousticAlertConfig()
	if !ok || after != before {
		t.Fatal("re-enabling did not restore the same validated pairing")
	}
}

func TestDuressAcousticAlertRePairCreatesFreshDeviceID(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	pairAlertFixture(t, shell, 0x22)
	before, ok := shell.DuressAcousticAlertConfig()
	if !ok {
		t.Fatal("first pairing is unavailable")
	}

	pairAlertFixture(t, shell, 0x33)
	after, ok := shell.DuressAcousticAlertConfig()
	if !ok {
		t.Fatal("second pairing is unavailable")
	}
	if after.ListenerPublicKey != before.ListenerPublicKey {
		t.Fatal("re-pairing changed the submitted listener public key")
	}
	if after.DeviceID == before.DeviceID {
		t.Fatal("re-pairing reused the previous device ID")
	}
}

func TestDuressAcousticAlertRandomFailureDoesNotChangePairing(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	pairAlertFixture(t, shell, 0x44)
	before, ok := shell.DuressAcousticAlertConfig()
	if !ok {
		t.Fatal("fixture pairing is unavailable")
	}
	_, encoded := listenerPublicKeyFixture()

	err := shell.pairDuressAcousticAlert(encoded, errorReader{})
	if err == nil || err.Error() != duressAcousticAlertRandomFailure {
		t.Fatalf("error = %v, want stable random failure copy", err)
	}
	after, ok := shell.DuressAcousticAlertConfig()
	if !ok || after != before {
		t.Fatal("random failure changed the existing pairing")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) {
	return 0, errors.New("reader detail that must not escape")
}

func TestDuressAcousticAlertCardIsPrimaryOnly(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	shell.showSecuritySection()

	primaryCopy := renderedObjectText(shell.window.Content())
	for _, phrase := range []string{
		"Acoustic duress alert",
		"short audible FSK sound",
		"already installed, running, and listening",
		"sender is anonymous",
		"Delivery is not guaranteed",
	} {
		if !strings.Contains(primaryCopy, phrase) {
			t.Fatalf("primary Security & Backup copy is missing %q", phrase)
		}
	}
	if findButton(shell.window.Content(), "Pair receiver") == nil {
		t.Fatal("primary Security & Backup is missing the pairing control")
	}
	if findButton(shell.window.Content(), "Test SOS") != nil {
		t.Fatal("acoustic alert card offers a misleading Test SOS action")
	}

	service := shell.controller.service.(*fakeService)
	pairAlertFixture(t, shell, 0x55)
	wantConfig, ok := shell.DuressAcousticAlertConfig()
	if !ok {
		t.Fatal("primary session did not expose its valid internal alert config")
	}
	service.duressSession = true
	shell.showSecuritySection()
	if gotConfig, ok := shell.DuressAcousticAlertConfig(); !ok || gotConfig != wantConfig {
		t.Fatal("duress exit handling cannot read the validated alert config")
	}
	duressCopy := renderedObjectText(shell.window.Content())
	for _, phrase := range []string{
		"Acoustic duress alert",
		"audible FSK",
		"receiver is paired",
		"sender is anonymous",
		"Delivery is not guaranteed",
	} {
		if strings.Contains(duressCopy, phrase) {
			t.Fatalf("duress Security & Backup exposes %q", phrase)
		}
	}
	for _, label := range []string{
		"Pair receiver",
		"Re-pair receiver",
		"Enable alerts",
		"Disable alerts",
	} {
		if findButton(shell.window.Content(), label) != nil {
			t.Fatalf("duress Security & Backup exposes %q", label)
		}
	}
}

func TestDuressAcousticAlertCardFitsSettingsColumn(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()

	card := shell.duressAcousticAlertCard()
	if width := card.MinSize().Width; width > settingsColumnWidth {
		t.Fatalf(
			"acoustic alert card demands %.0fpx of width; settings column is %dpx",
			width,
			settingsColumnWidth,
		)
	}
}

func TestDuressAcousticAlertStatusRelayoutKeepsControlsBelowCopy(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	card := shell.duressAcousticAlertCard()
	card.Resize(fyne.NewSize(settingsColumnWidth, card.MinSize().Height))

	var publicKey *widget.Entry
	walkObjects(card, func(object fyne.CanvasObject) {
		entry, ok := object.(*widget.Entry)
		if ok && entry.PlaceHolder == "Listener public key (Base64URL)" {
			publicKey = entry
		}
	})
	if publicKey == nil {
		t.Fatal("acoustic alert card is missing its public-key entry")
	}
	publicKey.SetText(base64.RawURLEncoding.EncodeToString(make([]byte, 31)))
	pair := findButton(card, "Pair receiver")
	if pair == nil {
		t.Fatal("acoustic alert card is missing its pair action")
	}
	pair.OnTapped()
	card.Resize(fyne.NewSize(settingsColumnWidth, card.MinSize().Height))

	var status *widget.Label
	walkObjects(card, func(object fyne.CanvasObject) {
		label, ok := object.(*widget.Label)
		if ok && label.Text == duressAcousticAlertInvalidLength {
			status = label
		}
	})
	if status == nil {
		t.Fatal("invalid key did not render the stable validation copy")
	}
	statusBottom := status.Position().Y + status.Size().Height
	if pair.Position().Y < statusBottom {
		t.Fatalf(
			"pair control starts at %.0fpx before dynamic status ends at %.0fpx",
			pair.Position().Y,
			statusBottom,
		)
	}
}
