// Package ui contains the testable presentation controller and Fyne desktop
// interface. It depends only on application/domain/generator/platform
// boundaries; storage and cryptography are composed by the command bootstrap.
package ui

import (
	"errors"
	"sort"
	"strings"

	"passwordmanager/internal/application"
	"passwordmanager/internal/domain"
	"passwordmanager/internal/generator"
)

const VaultFilename = "vault.pmv"

var (
	ErrPasswordConfirmation = errors.New("passwords do not match")
	ErrPasswordTooShort     = errors.New(
		"master password must be at least 12 characters",
	)
	ErrMutationNotApplied = errors.New(
		"credential change was not applied",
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
	service   application.Service
	generator generator.PasswordGenerator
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
	if len(masterPassword) < 12 {
		return ErrPasswordTooShort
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
