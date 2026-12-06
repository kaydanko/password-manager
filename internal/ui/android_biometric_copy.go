package ui

import (
	"errors"
	"strings"

	"fyne.io/fyne/v2/lang"

	"passwordmanager/internal/platform/biometrics"
)

// androidBiometricCopy is every sentence the Android biometric flow shows.
//
// Unlike the desktop copy, which builds sentences around a product name such
// as "Touch ID", each entry here is a whole sentence: Ukrainian grammar does
// not survive "Waiting for " + name. The language follows the phone's system
// language, the same rule Fyne already applies to its own dialog buttons.
type androidBiometricCopy struct {
	name          string
	toggleTitle   string
	toggleDetail  string
	offDetail     string
	unlockCaption string
	waiting       string

	noHardware             string
	noneEnrolled           string
	hardwareUnavailable    string
	securityUpdateRequired string
	unsupportedSystem      string
	unknown                string

	appLockHint       string
	settingsLockNote  string
	unavailableTitle  string
	openSettings      string
	close             string
	settingsNotOpened string

	authFailed  string
	lockedOut   string
	unavailable string
	stale       string
	invalidated string

	reenrollTitle   string
	reenrollMessage string
	reenrollAccept  string
	reenrollDecline string
	enabled         string

	hardwareTier string
	systemTier   string
	genericTier  string

	prompt biometrics.PromptCopy
}

var androidBiometricCopyEnglish = androidBiometricCopy{
	name:          "Biometric unlock",
	toggleTitle:   "Unlock with biometrics",
	toggleDetail:  "Fingerprint or face, checked by Android",
	offDetail:     "Your master password is never stored. Turning this on saves only this vault's encryption key, sealed by an Android Keystore key that works only after a strong fingerprint or face check.",
	unlockCaption: "Unlock with biometrics",
	waiting:       "Waiting for your fingerprint or face…",

	noHardware:             "This phone has no fingerprint sensor or face unlock that Android rates as strong enough to protect keys.",
	noneEnrolled:           "No fingerprint or face is set up on this phone yet. Add one in the phone's settings, then come back and turn this on.",
	hardwareUnavailable:    "The fingerprint or face sensor is busy or temporarily unavailable. Try again in a moment.",
	securityUpdateRequired: "Android has paused the biometric sensor until a security update is installed. Update the phone, then try again.",
	unsupportedSystem:      "Biometric unlock in this app needs Android 11 or newer.",
	unknown:                "Android did not say whether biometric unlock can be used on this phone.",

	appLockHint:       "Some phones, such as Samsung or Xiaomi, can lock a single app with the phone's own lock: you can turn that on in the phone's settings, but Password manager cannot turn it on for you.",
	settingsLockNote:  "Password manager locks while you are in the settings. When you come back, unlock it with your master password and turn this on.",
	unavailableTitle:  "Biometric unlock is not available",
	openSettings:      "Open phone settings",
	close:             "Close",
	settingsNotOpened: "The phone did not open its settings. Open them yourself and look for fingerprint or face.",

	authFailed:  "The fingerprint or face check did not finish. Try again or use your master password.",
	lockedOut:   "Too many attempts. Android has paused biometric checks for a while, so use your master password.",
	unavailable: "Biometric unlock is not available for this vault. Use your master password.",
	stale:       "Biometric unlock was turned off because the master password changed. Unlock with your master password, then turn it on again.",
	invalidated: "Fingerprints or faces on this phone changed, so biometric unlock was turned off to keep the vault safe. Unlock with your master password; you can turn it on again right after.",

	reenrollTitle:   "Turn biometric unlock back on?",
	reenrollMessage: "It was turned off because fingerprints or faces on this phone changed. Turning it on again takes one fingerprint or face check.",
	reenrollAccept:  "Turn on",
	reenrollDecline: "Not now",
	enabled:         "Biometric unlock is on.",

	hardwareTier: "Protection: hardware-enforced. The vault key is sealed by an Android Keystore key kept in the phone's secure hardware. Android uses it only after a strong fingerprint or face check, once per check, and destroys it when fingerprints or faces change.",
	systemTier:   "Protection: enforced by Android. The vault key is sealed by an Android Keystore key that is used only after a strong fingerprint or face check and destroyed when fingerprints or faces change. This phone keeps that key in software, not in secure hardware.",
	genericTier:  "The vault key is sealed by an Android Keystore key that is used only after a strong fingerprint or face check.",

	prompt: biometrics.PromptCopy{
		UnlockTitle:    "Unlock Password manager",
		UnlockSubtitle: "Confirm with your fingerprint or face",
		UnlockCancel:   "Use master password",
		EnrollTitle:    "Turn on biometric unlock",
		EnrollSubtitle: "Confirm with your fingerprint or face to save this vault's key",
		EnrollCancel:   "Cancel",
	},
}

var androidBiometricCopyUkrainian = androidBiometricCopy{
	name:          "Біометричне відмикання",
	toggleTitle:   "Відмикати біометрією",
	toggleDetail:  "Відбиток пальця або обличчя, перевіряє Android",
	offDetail:     "Майстер-пароль ніколи не зберігається. Якщо ввімкнути, телефон збереже лише ключ шифрування цього сховища, запечатаний ключем Android Keystore, який працює тільки після надійної перевірки відбитка чи обличчя.",
	unlockCaption: "Відімкнути біометрією",
	waiting:       "Чекаю на відбиток пальця чи обличчя…",

	noHardware:             "У цьому телефоні немає сканера відбитків чи розпізнавання обличчя, яке Android вважає досить надійним для захисту ключів.",
	noneEnrolled:           "На телефоні ще не налаштовано ні відбитка пальця, ні обличчя. Додайте їх у налаштуваннях телефона, поверніться й увімкніть цю функцію.",
	hardwareUnavailable:    "Сканер відбитків чи обличчя зараз зайнятий або тимчасово недоступний. Спробуйте ще раз за хвилину.",
	securityUpdateRequired: "Android вимкнув біометричний сканер, доки не встановлено оновлення безпеки. Оновіть телефон і спробуйте ще раз.",
	unsupportedSystem:      "Біометричне відмикання в цьому застосунку працює на Android 11 і новіших.",
	unknown:                "Android не повідомив, чи можна на цьому телефоні відмикати сховище біометрією.",

	appLockHint:       "Деякі телефони (Samsung, Xiaomi тощо) вміють замикати окремий застосунок власним замком телефона: його можна ввімкнути в налаштуваннях телефона, а сам Password manager увімкнути такий замок не може.",
	settingsLockNote:  "Поки ви в налаштуваннях, Password manager буде замкнений. Коли повернетеся, відімкніть його майстер-паролем і ввімкніть цю функцію.",
	unavailableTitle:  "Біометричне відмикання недоступне",
	openSettings:      "Відкрити налаштування телефона",
	close:             "Закрити",
	settingsNotOpened: "Телефон не відкрив налаштування. Відкрийте їх самі й знайдіть розділ про відбиток пальця чи обличчя.",

	authFailed:  "Перевірку відбитком чи обличчям не завершено. Спробуйте ще раз або введіть майстер-пароль.",
	lockedOut:   "Забагато спроб. Android на якийсь час вимкнув біометричну перевірку, тож введіть майстер-пароль.",
	unavailable: "Біометричне відмикання для цього сховища недоступне. Введіть майстер-пароль.",
	stale:       "Біометричне відмикання вимкнено, бо змінився майстер-пароль. Відімкніть сховище майстер-паролем і ввімкніть його знову.",
	invalidated: "Відбитки чи обличчя на телефоні змінилися, тому біометричне відмикання вимкнено, щоб захистити сховище. Відімкніть його майстер-паролем, і одразу можна буде ввімкнути біометрію знову.",

	reenrollTitle:   "Знову ввімкнути біометричне відмикання?",
	reenrollMessage: "Його вимкнено, бо на телефоні змінилися відбитки чи обличчя. Щоб увімкнути знову, потрібна одна перевірка відбитком або обличчям.",
	reenrollAccept:  "Увімкнути",
	reenrollDecline: "Не зараз",
	enabled:         "Біометричне відмикання ввімкнено.",

	hardwareTier: "Захист апаратний. Ключ сховища запечатаний ключем Android Keystore, що зберігається в захищеному чипі телефона. Android користується ним лише після надійної перевірки відбитка чи обличчя, щоразу окремо, і знищує його, коли змінюються відбитки чи обличчя.",
	systemTier:   "Захист забезпечує Android. Ключ сховища запечатаний ключем Android Keystore, яким можна скористатися лише після надійної перевірки відбитка чи обличчя; коли відбитки чи обличчя змінюються, ключ знищується. Цей телефон тримає такий ключ програмно, а не в захищеному чипі.",
	genericTier:  "Ключ сховища запечатаний ключем Android Keystore, яким можна скористатися лише після надійної перевірки відбитка чи обличчя.",

	prompt: biometrics.PromptCopy{
		UnlockTitle:    "Відімкнути Password manager",
		UnlockSubtitle: "Підтвердьте відбитком пальця або обличчям",
		UnlockCancel:   "Ввести майстер-пароль",
		EnrollTitle:    "Увімкнути біометричне відмикання",
		EnrollSubtitle: "Підтвердьте відбитком або обличчям, щоб зберегти ключ сховища",
		EnrollCancel:   "Скасувати",
	},
}

// systemLanguage reports the phone's language as a lowercase BCP 47 tag. It
// is a variable only so tests can pick the language.
var systemLanguage = func() string {
	return strings.ToLower(lang.SystemLocale().LanguageString())
}

// androidBiometricCopyFor picks Ukrainian for a Ukrainian system language and
// English for every other one.
func androidBiometricCopyFor(language string) androidBiometricCopy {
	language = strings.ToLower(strings.TrimSpace(language))
	if language == "uk" || strings.HasPrefix(language, "uk-") ||
		strings.HasPrefix(language, "uk_") {
		return androidBiometricCopyUkrainian
	}
	return androidBiometricCopyEnglish
}

func currentAndroidBiometricCopy() androidBiometricCopy {
	return androidBiometricCopyFor(systemLanguage())
}

// availabilityReason explains one device state in a sentence.
func (copy androidBiometricCopy) availabilityReason(
	availability biometrics.Availability,
) string {
	switch availability {
	case biometrics.AvailabilityNoHardware:
		return copy.noHardware
	case biometrics.AvailabilityNoneEnrolled:
		return copy.noneEnrolled
	case biometrics.AvailabilityHardwareUnavailable:
		return copy.hardwareUnavailable
	case biometrics.AvailabilitySecurityUpdateRequired:
		return copy.securityUpdateRequired
	case biometrics.AvailabilityUnsupportedSystem:
		return copy.unsupportedSystem
	default:
		return copy.unknown
	}
}

// unavailableMessage is the body of the modal shown when biometric unlock
// cannot be turned on: the reason, the note about the vault locking while
// the person is in the settings (only when the modal offers that trip), and
// the vendor app-lock hint.
func (copy androidBiometricCopy) unavailableMessage(
	availability biometrics.Availability,
) string {
	parts := []string{copy.availabilityReason(availability)}
	if availability.CanBeFixedInSettings() {
		parts = append(parts, copy.settingsLockNote)
	}
	parts = append(parts, copy.appLockHint)
	return strings.Join(parts, "\n\n")
}

func (copy androidBiometricCopy) tierText(tier biometrics.Tier) string {
	switch tier {
	case biometrics.TierHardwareKeystore:
		return copy.hardwareTier
	case biometrics.TierSystemKeystore:
		return copy.systemTier
	default:
		return copy.genericTier
	}
}

// errorMessage turns a biometric error into a sentence, or reports false for
// an error that is not about biometrics.
func (copy androidBiometricCopy) errorMessage(err error) (string, bool) {
	switch {
	case err == nil:
		return "", false
	case errors.Is(err, ErrBiometricKeyStale):
		return copy.stale, true
	case errors.Is(err, biometrics.ErrKeyInvalidated):
		return copy.invalidated, true
	case errors.Is(err, biometrics.ErrLockedOut):
		return copy.lockedOut, true
	case errors.Is(err, biometrics.ErrAuthenticationFailed):
		return copy.authFailed, true
	case errors.Is(err, biometrics.ErrUnavailable),
		errors.Is(err, biometrics.ErrNotEnrolled):
		return copy.unavailable, true
	default:
		return "", false
	}
}
