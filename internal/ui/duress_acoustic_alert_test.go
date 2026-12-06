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

// pairingCodeFixture is a receiver's pairing code: a valid X25519 public key
// followed by a 32-byte pairing secret, as unpadded Base64URL.
func pairingCodeFixture() (publicKey, secret [32]byte, encoded string) {
	for index := range publicKey {
		publicKey[index] = byte(index + 1)
		secret[index] = byte(0x80 + index)
	}
	return publicKey, secret, encodePairingCode(publicKey, secret)
}

func encodePairingCode(publicKey, secret [32]byte) string {
	return base64.RawURLEncoding.EncodeToString(append(publicKey[:], secret[:]...))
}

func pairAlertFixture(t *testing.T, shell *Application, fill byte) {
	t.Helper()
	_, _, encoded := pairingCodeFixture()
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
	publicKey, secret, canonical := pairingCodeFixture()
	padded := base64.URLEncoding.EncodeToString(append(publicKey[:], secret[:]...))
	deviceBytes := bytes.Repeat([]byte{0xa5}, 16)

	if err := shell.pairDuressAcousticAlert(
		"  "+padded+"\n",
		bytes.NewReader(deviceBytes),
	); err != nil {
		t.Fatalf("pair acoustic alert: %v", err)
	}
	if got := shell.preferences.String(
		preferenceDuressAcousticAlertPairingCode,
	); got != canonical {
		t.Fatalf("stored pairing code = %q, want canonical %q", got, canonical)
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
	if config.ListenerPublicKey != publicKey || config.PairingSecret != secret {
		t.Fatal("round-trip changed the listener public key or pairing secret")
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

func TestDuressAcousticAlertRejectsInvalidPairingCode(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	publicKey, _, _ := pairingCodeFixture()

	tests := []struct {
		name  string
		value string
		want  string
	}{
		{
			name:  "base64",
			value: strings.Repeat("A", pairingCodeRawBase64URLLength-1) + "!",
			want:  duressAcousticAlertInvalidEncoding,
		},
		{
			name:  "length",
			value: base64.RawURLEncoding.EncodeToString(make([]byte, 63)),
			want:  duressAcousticAlertInvalidLength,
		},
		{
			name:  "PMA1 public key",
			value: base64.RawURLEncoding.EncodeToString(publicKey[:]),
			want:  duressAcousticAlertLegacyKey,
		},
		{
			name:  "padded PMA1 public key",
			value: base64.URLEncoding.EncodeToString(publicKey[:]),
			want:  duressAcousticAlertLegacyKey,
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
				t.Fatal("an invalid pairing code enabled acoustic alerts")
			}
			if got := shell.preferences.String(
				preferenceDuressAcousticAlertPairingCode,
			); got != "" {
				t.Fatalf("an invalid pairing code was persisted as %q", got)
			}
		})
	}
}

func TestDuressAcousticAlertRejectsUnusablePairingValues(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	validKey, validSecret, _ := pairingCodeFixture()
	tests := []struct {
		name      string
		publicKey [32]byte
		secret    [32]byte
		want      string
	}{
		{name: "all-zero key", secret: validSecret, want: duressAcousticAlertInvalidKey},
		{name: "low-order key", publicKey: [32]byte{1}, secret: validSecret, want: duressAcousticAlertInvalidKey},
		{name: "all-zero secret", publicKey: validKey, want: duressAcousticAlertInvalidSecret},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := shell.pairDuressAcousticAlert(
				encodePairingCode(test.publicKey, test.secret),
				bytes.NewReader(make([]byte, 16)),
			)
			if err == nil || err.Error() != test.want {
				t.Fatalf("pairing error = %v, want stable copy %q", err, test.want)
			}
			if shell.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
				t.Fatal("an unusable pairing enabled acoustic alerts")
			}
			if got := shell.preferences.String(
				preferenceDuressAcousticAlertPairingCode,
			); got != "" {
				t.Fatalf("an unusable pairing was persisted as %q", got)
			}
		})
	}
}

func TestDuressAcousticAlertRejectsUnexpectedEncodedLengthBeforeDecode(
	t *testing.T,
) {
	hugeCorruptPreference := strings.Repeat("A", 1<<20) + "!"
	_, _, _, err := parsePairingCode(hugeCorruptPreference)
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

	validKey, _, _ := pairingCodeFixture()
	for _, value := range []string{
		"not/base64+url",
		base64.RawURLEncoding.EncodeToString(make([]byte, 63)),
		base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
		encodePairingCode(validKey, [32]byte{}),
		base64.RawURLEncoding.EncodeToString(validKey[:]),
	} {
		shell.preferences.SetString(preferenceDuressAcousticAlertPairingCode, value)
		if _, ok := shell.DuressAcousticAlertConfig(); ok {
			t.Fatalf("corrupt stored pairing code %q returned an enabled config", value)
		}
	}
}

func TestHugeCorruptDuressAcousticPreferenceSilentlyOptsOutAndLocks(
	t *testing.T,
) {
	shell, service, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	shell.preferences.SetString(
		preferenceDuressAcousticAlertPairingCode,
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
	if after.ListenerPublicKey != before.ListenerPublicKey ||
		after.PairingSecret != before.PairingSecret {
		t.Fatal("re-pairing changed the submitted pairing values")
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
	_, _, encoded := pairingCodeFixture()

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
		"The code is a secret",
		"quantum computer",
		"a recorded alert can be replayed",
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
		"pairing code",
		"can be replayed",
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

	var pairingCode *widget.Entry
	walkObjects(card, func(object fyne.CanvasObject) {
		entry, ok := object.(*widget.Entry)
		if ok && entry.PlaceHolder == "Receiver pairing code (Base64URL)" {
			pairingCode = entry
		}
	})
	if pairingCode == nil {
		t.Fatal("acoustic alert card is missing its pairing-code entry")
	}
	pairingCode.SetText(base64.RawURLEncoding.EncodeToString(make([]byte, 63)))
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

func findPairingCodeEntry(root fyne.CanvasObject) *widget.Entry {
	var found *widget.Entry
	walkObjects(root, func(object fyne.CanvasObject) {
		entry, ok := object.(*widget.Entry)
		if ok && entry.PlaceHolder == "Receiver pairing code (Base64URL)" {
			found = entry
		}
	})
	return found
}

// The pairing code carries the secret that protects recorded alerts, so the
// card treats it like a password: masked, cleared once used, never shown
// again, and wiped with the other screen secrets.
func TestDuressAcousticAlertPairingCodeIsTreatedAsASecret(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	_, _, encoded := pairingCodeFixture()

	card := shell.duressAcousticAlertCard()
	entry := findPairingCodeEntry(card)
	if entry == nil {
		t.Fatal("the card has no pairing-code entry")
	}
	if !entry.Password {
		t.Fatal("the pairing code is typed into a visible entry")
	}
	shell.overlayMu.Lock()
	owned := false
	for _, screenEntry := range shell.screenEntries {
		owned = owned || screenEntry == entry
	}
	shell.overlayMu.Unlock()
	if !owned {
		t.Fatal("the pairing-code entry is not wiped with the screen secrets")
	}

	entry.SetText(encoded)
	findButton(card, "Pair receiver").OnTapped()
	if entry.Text != "" {
		t.Fatal("the pairing code stayed in the entry after pairing")
	}
	if _, ok := shell.DuressAcousticAlertConfig(); !ok {
		t.Fatal("pairing through the card did not take effect")
	}
	again := findPairingCodeEntry(shell.duressAcousticAlertCard())
	if again == nil || again.Text != "" {
		t.Fatal("a rebuilt card shows the stored pairing code")
	}
	if strings.Contains(renderedObjectText(shell.duressAcousticAlertCard()), encoded) {
		t.Fatal("the card renders the stored pairing code")
	}
}

// A PMA1 pairing held only a public key and cannot seal PMA2 records. It is
// removed, alerts are off, and the card says why.
func TestLegacyDuressAcousticAlertPairingAsksToPairAgain(t *testing.T) {
	shell, cleanup := newSecretsShell(t)
	defer cleanup()
	publicKey, _, _ := pairingCodeFixture()
	shell.preferences.SetBool(preferenceDuressAcousticAlertEnabled, true)
	shell.preferences.SetString(
		preferenceDuressAcousticAlertLegacyPublicKey,
		base64.RawURLEncoding.EncodeToString(publicKey[:]),
	)
	shell.preferences.SetString(
		preferenceDuressAcousticAlertDeviceID,
		base64.RawURLEncoding.EncodeToString(make([]byte, 16)),
	)
	if _, ok := shell.DuressAcousticAlertConfig(); ok {
		t.Fatal("a PMA1 pairing produced an alert config")
	}

	card := shell.duressAcousticAlertCard()
	if !strings.Contains(renderedObjectText(card), duressAcousticAlertRepairNeeded) {
		t.Fatalf("the card does not explain the re-pairing:\n%s", renderedObjectText(card))
	}
	if shell.preferences.String(preferenceDuressAcousticAlertLegacyPublicKey) != "" {
		t.Fatal("the PMA1 public key is still stored")
	}
	if shell.preferences.Bool(preferenceDuressAcousticAlertEnabled) {
		t.Fatal("alerts stayed enabled without a usable pairing")
	}
}

func TestDuressExitForwardsThePairingSecret(t *testing.T) {
	shell, service, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	_, secret, _ := pairingCodeFixture()
	shell.manualLock()
	if !bytes.Equal(service.duressAlertSecret, secret[:]) {
		t.Fatalf("the exit path sealed with secret %x, want %x",
			service.duressAlertSecret, secret[:])
	}
}
