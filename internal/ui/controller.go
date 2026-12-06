// Package ui contains the testable presentation controller and Fyne desktop
// interface. It depends only on application/domain/generator/platform
// boundaries; storage and cryptography are composed by the command bootstrap.
package ui

import (
	"errors"
	"sort"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"passwordmanager/internal/application"
	"passwordmanager/internal/domain"
	"passwordmanager/internal/generator"
	"passwordmanager/internal/passwordstrength"
	"passwordmanager/internal/platform/biometrics"
)

// VaultFilename is the primary vault file name inside the application's
// private storage directory.
const VaultFilename = "vault.pmv"

// MinMasterPasswordRunes is the documented minimum master-password length,
// measured in characters rather than UTF-8 bytes.
const MinMasterPasswordRunes = 12

var (
	// ErrPasswordConfirmation means the two entered passwords differed.
	ErrPasswordConfirmation = errors.New("passwords do not match")
	// ErrPasswordTooShort means the master password had fewer than
	// MinMasterPasswordRunes characters.
	ErrPasswordTooShort = errors.New(
		"master password must be at least 12 characters",
	)
	// ErrPasswordTooGuessable means the master password is among the first
	// ones guessing tools try, as judged by passwordstrength.
	ErrPasswordTooGuessable = errors.New(
		"master password is too easy to guess",
	)
	// ErrMutationNotApplied means a credential change was rolled back because
	// the immediate save failed. The last saved vault is still open and the
	// service is clean.
	ErrMutationNotApplied = errors.New(
		"credential change was not applied",
	)
	// ErrBiometricKeyStale means the enrolled key no longer opens this vault,
	// which happens after the master password is changed. The stale entry has
	// already been removed; the user must unlock with the master password and
	// re-enable biometric unlock.
	ErrBiometricKeyStale = errors.New(
		"the saved biometric key no longer matches this vault",
	)
)

type mutationSaveError struct {
	cause error
}

func (err *mutationSaveError) Error() string {
	return ErrMutationNotApplied.Error()
}

func (err *mutationSaveError) Unwrap() error {
	return err.cause
}

func (err *mutationSaveError) Is(target error) bool {
	return target == ErrMutationNotApplied ||
		errors.Is(err.cause, target)
}

// PresentedError is safe for direct display. Cause is retained only for
// programmatic inspection and must not be shown in UI text.
type PresentedError struct {
	Message string
	Warning bool
	Cause   error
}

func (err *PresentedError) Error() string {
	if err == nil {
		return ""
	}
	return err.Message
}

func (err *PresentedError) Unwrap() error {
	if err == nil {
		return nil
	}
	return err.Cause
}

// PresentError converts an internal error into stable, secret-free UI text.
func PresentError(err error) *PresentedError {
	if err == nil {
		return nil
	}
	if message, ok := currentBiometricErrorMessage(err); ok {
		return &PresentedError{
			Message: message,
			Cause:   err,
		}
	}
	switch {
	case errors.Is(err, ErrMutationNotApplied):
		return &PresentedError{
			Message: "The change was not applied because the vault could not be saved. Your last saved vault is still open.",
			Cause:   err,
		}
	case errors.Is(err, ErrPasswordConfirmation):
		return &PresentedError{
			Message: "The password confirmation does not match.",
			Cause:   err,
		}
	case errors.Is(err, ErrPasswordTooShort):
		return &PresentedError{
			Message: "Use at least 12 characters for the master password.",
			Cause:   err,
		}
	case errors.Is(err, ErrPasswordTooGuessable):
		// The hint under the entry already says why and what to do instead.
		return &PresentedError{
			Message: "Choose a harder master password.",
			Cause:   err,
		}
	case errors.Is(err, ErrDuressPasswordTooGuessable):
		return &PresentedError{
			Message: "Choose a harder duress password.",
			Cause:   err,
		}
	case errors.Is(err, ErrDuressPasswordConfirmation):
		return &PresentedError{
			Message: "The duress password confirmation does not match.",
			Cause:   err,
		}
	case errors.Is(err, ErrDuressPasswordTooShort):
		return &PresentedError{
			Message: "Use at least 12 characters for the duress password.",
			Cause:   err,
		}
	case errors.Is(err, generator.ErrInvalidLength),
		errors.Is(err, generator.ErrNoCharacterClass),
		errors.Is(err, generator.ErrInsufficientSpace):
		return &PresentedError{
			Message: err.Error(),
			Cause:   err,
		}
	default:
		view := application.DescribeError(err)
		return &PresentedError{
			Message: view.Message,
			Warning: view.Severity == application.ErrorSeverityWarning,
			Cause:   err,
		}
	}
}

// Controller coordinates presentation flows without importing storage or
// cryptography packages.
type Controller struct {
	service          application.Service
	generator        generator.PasswordGenerator
	biometrics       biometrics.KeyStore
	biometricVaultID string
	// biometricReenrollOffer records that the operating system turned
	// biometric unlock off (Android invalidates the key when fingerprints or
	// faces change). The next master-password unlock offers to turn it on
	// again, once.
	biometricReenrollOffer atomic.Bool
}

// NewController creates a presentation controller.
func NewController(
	service application.Service,
	passwordGenerator generator.PasswordGenerator,
) *Controller {
	return &Controller{
		service:   service,
		generator: passwordGenerator,
	}
}

// CreateVault validates confirmation, creates, and unlocks the default vault.
func (controller *Controller) CreateVault(
	masterPassword, confirmation string,
) error {
	if err := validateNewMasterPassword(
		masterPassword,
		confirmation,
	); err != nil {
		return err
	}
	password := []byte(masterPassword)
	defer wipe(password)
	return controller.service.Create(VaultFilename, password)
}

// ResetVault erases the existing vault and creates a new empty one.
//
// This is the recovery path for a forgotten master password, and "recovery"
// only ever means starting over: the vault key is derived from the master
// password alone, so nothing in the encrypted file can be read without it. The
// stored credentials are destroyed. The UI must confirm that with the user
// before calling this.
func (controller *Controller) ResetVault(
	masterPassword, confirmation string,
) error {
	if err := validateNewMasterPassword(
		masterPassword,
		confirmation,
	); err != nil {
		return err
	}
	password := []byte(masterPassword)
	defer wipe(password)
	if err := controller.service.Reset(VaultFilename, password); err != nil {
		return err
	}
	// Any enrolled key opened the vault that was just erased, so it cannot
	// open the new one. Removing it here keeps the unlock screen from offering
	// a Touch ID button that is guaranteed to fail.
	if controller.biometrics != nil {
		_ = controller.biometrics.Unenroll(controller.biometricVaultID)
	}
	return nil
}

// Unlock opens the default vault.
func (controller *Controller) Unlock(masterPassword string) error {
	password := []byte(masterPassword)
	defer wipe(password)
	return controller.service.Open(VaultFilename, password)
}

// Lock locks only a clean vault, preserving the service's unsaved-change
// protection for a visible confirmation flow.
func (controller *Controller) Lock() error {
	return controller.service.Lock()
}

// ForceLock intentionally discards an unsaved in-memory copy. Security
// lifecycle events use this after the UI has made the behavior explicit.
func (controller *Controller) ForceLock() {
	controller.service.DiscardAndLock()
}

// IsDirty reports whether locking needs an explicit discard decision.
func (controller *Controller) IsDirty() bool {
	return controller.service.IsDirty()
}

// IsDuressSession is used only to omit controls that would disclose the
// primary vault while the secondary vault is active.
func (controller *Controller) IsDuressSession() bool {
	return controller.service.IsDuressSession()
}

// ValidateDuressAlertPairing keeps presentation code behind the application
// boundary while pairing a receiver.
func (controller *Controller) ValidateDuressAlertPairing(
	recipientPublicKey, pairingSecret []byte,
) error {
	return application.ValidateDuressAlertPairing(recipientPublicKey, pairingSecret)
}

// PrepareDuressAlert returns only opaque PMA2 ciphertext records. The
// controller never receives vault keys or alert plaintext.
func (controller *Controller) PrepareDuressAlert(
	recipientPublicKey, pairingSecret, deviceID []byte,
) (application.DuressAlertRecords, error) {
	return controller.service.PrepareDuressAlert(
		recipientPublicKey,
		pairingSecret,
		deviceID,
	)
}

// Credentials returns a stable title-sorted copy matching query.
func (controller *Controller) Credentials(
	query string,
) ([]domain.Credential, error) {
	var (
		credentials []domain.Credential
		err         error
	)
	if strings.TrimSpace(query) == "" {
		credentials, err = controller.service.Credentials()
	} else {
		credentials, err = controller.service.Search(query)
	}
	if err != nil {
		return nil, err
	}
	sort.SliceStable(credentials, func(i, j int) bool {
		return strings.ToLower(credentials[i].Title) <
			strings.ToLower(credentials[j].Title)
	})
	return credentials, nil
}

// AddCredential mutates the in-memory vault and immediately publishes it.
func (controller *Controller) AddCredential(
	credential domain.Credential,
) (domain.Credential, error) {
	baseline, err := controller.cleanSnapshot()
	if err != nil {
		return domain.Credential{}, err
	}
	defer clearSnapshot(&baseline)
	added, err := controller.service.AddCredential(credential)
	if err != nil {
		return domain.Credential{}, err
	}
	saveErr := controller.service.Save()
	if controller.rollbackFailedMutation(baseline, saveErr) {
		return domain.Credential{}, &mutationSaveError{cause: saveErr}
	}
	return added, saveErr
}

// UpdateCredential mutates the in-memory vault and immediately publishes it.
func (controller *Controller) UpdateCredential(
	credential domain.Credential,
) (domain.Credential, error) {
	baseline, err := controller.cleanSnapshot()
	if err != nil {
		return domain.Credential{}, err
	}
	defer clearSnapshot(&baseline)
	updated, err := controller.service.UpdateCredential(credential)
	if err != nil {
		return domain.Credential{}, err
	}
	saveErr := controller.service.Save()
	if controller.rollbackFailedMutation(baseline, saveErr) {
		return domain.Credential{}, &mutationSaveError{cause: saveErr}
	}
	return updated, saveErr
}

// DeleteCredential removes a credential and immediately publishes the vault.
func (controller *Controller) DeleteCredential(id string) error {
	baseline, err := controller.cleanSnapshot()
	if err != nil {
		return err
	}
	defer clearSnapshot(&baseline)
	if err := controller.service.DeleteCredential(id); err != nil {
		return err
	}
	saveErr := controller.service.Save()
	if controller.rollbackFailedMutation(baseline, saveErr) {
		return &mutationSaveError{cause: saveErr}
	}
	return saveErr
}

// Save retries publication after a recoverable save failure.
func (controller *Controller) Save() error {
	return controller.service.Save()
}

// ChangeMasterPassword validates and transactionally republishes the vault.
func (controller *Controller) ChangeMasterPassword(
	masterPassword, confirmation string,
) error {
	if err := validateNewMasterPassword(
		masterPassword,
		confirmation,
	); err != nil {
		return err
	}
	password := []byte(masterPassword)
	defer wipe(password)
	return controller.service.ChangeMasterPassword(password)
}

// GeneratePassword generates a password using the core generator.
func (controller *Controller) GeneratePassword(
	options generator.PasswordOptions,
) (string, error) {
	return controller.generator.Generate(options)
}

func (controller *Controller) cleanSnapshot() (domain.Vault, error) {
	if controller.service.IsDirty() {
		return domain.Vault{}, application.ErrUnsavedChanges
	}
	return controller.service.Snapshot()
}

func (controller *Controller) rollbackFailedMutation(
	baseline domain.Vault,
	saveErr error,
) bool {
	if saveErr == nil || !controller.service.IsDirty() {
		return false
	}
	if err := controller.service.RestoreSnapshot(baseline); err != nil {
		return false
	}
	return true
}

func validateNewMasterPassword(
	masterPassword, confirmation string,
) error {
	if masterPassword != confirmation {
		return ErrPasswordConfirmation
	}
	// The documented rule is a character count, so measure runes. Counting
	// bytes would accept a six-character Cyrillic password as "12".
	if utf8.RuneCountInString(masterPassword) < MinMasterPasswordRunes {
		return ErrPasswordTooShort
	}
	// A stolen vault file can be attacked offline without limit, and guessing
	// tools try likely passwords first. Refuse the ones they reach early.
	if passwordstrength.Assess(masterPassword).Verdict == passwordstrength.Refused {
		return ErrPasswordTooGuessable
	}
	return nil
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func clearSnapshot(snapshot *domain.Vault) {
	if snapshot == nil {
		return
	}
	for index := range snapshot.Credentials {
		snapshot.Credentials[index].Title = ""
		snapshot.Credentials[index].Username = ""
		snapshot.Credentials[index].Password = ""
		snapshot.Credentials[index].URL = ""
		snapshot.Credentials[index].Notes = ""
		for tagIndex := range snapshot.Credentials[index].Tags {
			snapshot.Credentials[index].Tags[tagIndex] = ""
		}
		snapshot.Credentials[index].Tags = nil
	}
	snapshot.Credentials = nil
}

// --- Biometric unlock -------------------------------------------------------

// SetBiometrics attaches an OS biometric key store to the controller.
//
// It is a setter rather than a constructor argument so that the many existing
// call sites and tests that do not exercise biometrics stay unchanged, and so
// that a nil store simply means "this build has no biometric support".
func (controller *Controller) SetBiometrics(
	store biometrics.KeyStore,
	vaultID string,
) {
	controller.biometrics = store
	controller.biometricVaultID = vaultID
	// Android's prompt shows text the app supplies, so it follows the
	// phone's language like the rest of the Android biometric copy.
	if localizer, ok := store.(biometrics.PromptLocalizer); ok {
		localizer.SetPromptCopy(currentAndroidBiometricCopy().prompt)
	}
}

// BiometricsAvailability explains whether biometric unlock can be turned on
// and, if not, why. Adapters that cannot tell the reasons apart are described
// by Available alone.
func (controller *Controller) BiometricsAvailability() biometrics.Availability {
	if controller.biometrics == nil {
		return biometrics.AvailabilityUnknown
	}
	if reporter, ok := controller.biometrics.(biometrics.AvailabilityReporter); ok {
		return reporter.Availability()
	}
	if controller.biometrics.Available() {
		return biometrics.AvailabilityReady
	}
	return biometrics.AvailabilityUnknown
}

// BiometricsExplainAvailability reports whether the attached adapter can say
// why biometric unlock is unavailable, which is what lets the UI offer the
// toggle and explain a refusal instead of hiding it.
func (controller *Controller) BiometricsExplainAvailability() bool {
	_, ok := controller.biometrics.(biometrics.AvailabilityReporter)
	return ok
}

// OpenBiometricSettings opens the system screen where fingerprints or faces
// are added, if the platform has one.
func (controller *Controller) OpenBiometricSettings() error {
	opener, ok := controller.biometrics.(biometrics.SettingsOpener)
	if !ok {
		return biometrics.ErrUnavailable
	}
	return opener.OpenBiometricSettings()
}

// CheckBiometricInvalidation reports, without prompting, whether the stored
// key was invalidated by the operating system. An invalidated entry is
// removed, and the next master-password unlock offers to enable biometric
// unlock again.
func (controller *Controller) CheckBiometricInvalidation() bool {
	checker, ok := controller.biometrics.(biometrics.InvalidationChecker)
	if !ok || !controller.biometrics.Enrolled(controller.biometricVaultID) {
		return false
	}
	if !checker.Invalidated(controller.biometricVaultID) {
		return false
	}
	controller.biometricReenrollOffer.Store(true)
	return true
}

// TakeBiometricReenrollOffer reports, once, whether the person should be
// offered to turn biometric unlock back on after the operating system turned
// it off. It is false when biometric unlock cannot be enabled right now or is
// already enabled again.
func (controller *Controller) TakeBiometricReenrollOffer() bool {
	if controller.service.IsDuressSession() {
		// The decoy vault must not re-enroll under the primary vault's ID.
		// The offer is left pending for the next primary unlock.
		return false
	}
	if !controller.biometricReenrollOffer.Swap(false) {
		return false
	}
	return controller.BiometricsAvailable() &&
		!controller.biometrics.Enrolled(controller.biometricVaultID)
}

// BiometricsAvailable reports whether this device and build can store a vault
// key behind biometric authentication.
func (controller *Controller) BiometricsAvailable() bool {
	return controller.biometrics != nil && controller.biometrics.Available()
}

// BiometricsHardwarePresent reports whether the platform adapter can identify
// a biometric/Hello capability separately from key-storage availability.
func (controller *Controller) BiometricsHardwarePresent() bool {
	probe, ok := controller.biometrics.(interface{ HardwarePresent() bool })
	return ok && probe.HardwarePresent()
}

// BiometricsTier reports how the stored key is protected, so the UI can state
// the real strength instead of implying hardware enforcement.
func (controller *Controller) BiometricsTier() biometrics.Tier {
	if perVault, ok := controller.biometrics.(biometrics.VaultTierReporter); ok {
		return perVault.TierFor(controller.biometricVaultID)
	}
	probe, ok := controller.biometrics.(interface{ Tier() biometrics.Tier })
	if !ok {
		return biometrics.TierNone
	}
	return probe.Tier()
}

// BiometricsStored reports whether the adapter holds an entry for this vault,
// whether or not biometric checks can run at this moment.
func (controller *Controller) BiometricsStored() bool {
	return controller.biometrics != nil &&
		controller.biometrics.Enrolled(controller.biometricVaultID)
}

// BiometricsEnrolled reports whether a vault key is currently stored.
func (controller *Controller) BiometricsEnrolled() bool {
	return controller.BiometricsAvailable() &&
		controller.biometrics.Enrolled(controller.biometricVaultID)
}

// UnlockWithBiometrics prompts for the biometric check and unlocks the vault
// with the stored key.
//
// A stale key — one enrolled before a master-password change — fails
// authentication. That case is not an error the user should have to interpret,
// so the stale entry is removed and the caller falls back to the master
// password.
func (controller *Controller) UnlockWithBiometrics() error {
	if !controller.BiometricsAvailable() {
		return biometrics.ErrUnavailable
	}

	key, err := controller.biometrics.Unlock(
		controller.biometricVaultID,
		"Unlock your Password manager vault",
	)
	if err != nil {
		if errors.Is(err, biometrics.ErrKeyInvalidated) {
			// The adapter already removed the dead entry. The master
			// password opens the vault; after that, offer to enroll again.
			controller.biometricReenrollOffer.Store(true)
		}
		return err
	}
	defer wipe(key)

	if err := controller.service.OpenWithVaultKey(
		VaultFilename,
		key,
	); err != nil {
		if errors.Is(err, application.ErrAuthentication) {
			// The enrolled key no longer matches this vault.
			_ = controller.biometrics.Unenroll(controller.biometricVaultID)
			return ErrBiometricKeyStale
		}
		return err
	}
	return nil
}

// EnrollBiometrics stores the unlocked vault's key behind biometric
// protection. The vault must already be unlocked with the master password.
func (controller *Controller) EnrollBiometrics() error {
	if !controller.BiometricsAvailable() ||
		controller.service.IsDuressSession() {
		// Enrollment is keyed by the vault file, so from the decoy vault it
		// would replace the primary vault's entry. The error is the ordinary
		// "unavailable" one, which says nothing about duress.
		return biometrics.ErrUnavailable
	}

	key, err := controller.service.ExportVaultKey()
	if err != nil {
		return err
	}
	defer wipe(key)

	if err := controller.biometrics.Enroll(
		controller.biometricVaultID,
		key,
	); err != nil {
		return err
	}
	controller.biometricReenrollOffer.Store(false)
	return nil
}

// BiometricEnrollmentPrompts reports whether enrolling shows a system prompt
// and therefore has to run off the UI thread. Android requires a biometric
// check to seal the key, and its adapter is the one that explains
// availability; the Touch ID and Windows Hello adapters enroll silently.
func (controller *Controller) BiometricEnrollmentPrompts() bool {
	return controller.BiometricsExplainAvailability()
}

// DisableBiometrics removes any stored vault key.
func (controller *Controller) DisableBiometrics() error {
	if controller.service.IsDuressSession() {
		// Same reason as EnrollBiometrics: the entry is the primary vault's.
		return biometrics.ErrUnavailable
	}
	controller.biometricReenrollOffer.Store(false)
	if controller.biometrics == nil {
		return nil
	}
	return controller.biometrics.Unenroll(controller.biometricVaultID)
}
