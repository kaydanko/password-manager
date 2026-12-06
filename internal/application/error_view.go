package application

import (
	"errors"

	"passwordmanager/internal/cryptography"
	"passwordmanager/internal/storage"
)

// ErrorSeverity tells presentation layers how prominently to surface an
// operation result without exposing storage or cryptography implementation
// details outside the application boundary.
type ErrorSeverity uint8

// Severity levels for a presented error.
const (
	// ErrorSeverityError marks an operation that did not take effect.
	ErrorSeverityError ErrorSeverity = iota
	// ErrorSeverityWarning marks an operation that did take effect but whose
	// durability or completeness could not be confirmed.
	ErrorSeverityWarning
)

// ErrorView is a presentation-safe description of an application error.
type ErrorView struct {
	Message  string
	Severity ErrorSeverity
}

// DescribeError maps implementation errors to stable, secret-free messages.
// Callers should display Message and must not surface the wrapped error.
func DescribeError(err error) ErrorView {
	switch {
	case err == nil:
		return ErrorView{}
	case errors.Is(err, storage.ErrDurabilityUncertain):
		return ErrorView{
			Message:  "The change is visible, but the system could not confirm it was fully written to disk. Keep the app open and make another backup soon.",
			Severity: ErrorSeverityWarning,
		}
	case errors.Is(err, storage.ErrPartialPublication):
		return ErrorView{
			Message: "The backup was updated, but the main vault was not. Your unlocked changes are still available; try saving again.",
		}
	case errors.Is(err, storage.ErrConcurrentModification):
		return ErrorView{
			Message: "The vault changed in another process. Your unsaved copy is still open; lock without saving, then unlock the newest vault.",
		}
	case errors.Is(err, cryptography.ErrAuthentication):
		return ErrorView{
			Message: "That master password did not unlock this vault.",
		}
	case errors.Is(err, storage.ErrVaultNotFound):
		return ErrorView{
			Message: "No vault was found in this app's private data folder.",
		}
	case errors.Is(err, storage.ErrVaultAlreadyExists):
		return ErrorView{
			Message: "A vault already exists. Return to Unlock instead of creating another one.",
		}
	case errors.Is(err, storage.ErrVaultFileTooLarge):
		return ErrorView{
			Message: "The encrypted vault is too large to open safely.",
		}
	case errors.Is(err, storage.ErrVaultFileEmpty),
		errors.Is(err, storage.ErrVaultNotRegular),
		errors.Is(err, storage.ErrUnsafeVaultPath),
		errors.Is(err, ErrInvalidVaultData):
		return ErrorView{
			Message: "The vault file is invalid or cannot be used safely.",
		}
	case errors.Is(err, ErrUnsupportedVaultVersion):
		return ErrorView{
			Message: "This vault was created by a newer, unsupported version of the app.",
		}
	case errors.Is(err, ErrInvalidMasterPassword):
		return ErrorView{Message: "Enter a master password."}
	case errors.Is(err, ErrDuressAlreadyConfigured):
		return ErrorView{
			Message: "A duress password is already configured. Lock the app and unlock with it to review or edit the decoy vault.",
		}
	case errors.Is(err, ErrDuressPasswordConflict):
		return ErrorView{
			Message: "Choose a duress password that is different from the primary master password.",
		}
	case errors.Is(err, ErrDuressUnavailable):
		return ErrorView{
			Message: "This protection can only be configured from the primary vault.",
		}
	case errors.Is(err, ErrInvalidDuressSeed):
		return ErrorView{
			Message: "The decoy vault could not be generated safely. Try again.",
		}
	case errors.Is(err, ErrInvalidCredential):
		return ErrorView{Message: "Give this credential a title and valid values."}
	case errors.Is(err, ErrCredentialNotFound):
		return ErrorView{Message: "That credential no longer exists."}
	case errors.Is(err, ErrUnsavedChanges):
		return ErrorView{
			Message: "The vault has unsaved changes. Save them or explicitly discard them before locking.",
		}
	case errors.Is(err, ErrVaultNotUnlocked):
		return ErrorView{Message: "Unlock the vault to continue."}
	case errors.Is(err, ErrVaultAlreadyUnlocked):
		return ErrorView{Message: "The vault is already unlocked."}
	default:
		return ErrorView{
			Message: "The operation could not be completed. Your vault remains unchanged.",
		}
	}
}
