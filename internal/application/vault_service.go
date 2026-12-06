// Package application coordinates the in-memory vault, encryption session,
// and durable ciphertext storage.
package application

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/storage"
)

// CurrentVaultVersion is the plaintext vault schema version this build
// writes. A file declaring a higher version is reported as unsupported rather
// than as corruption.
const CurrentVaultVersion uint32 = 1

const (
	// credentialIDBytes is the 128-bit random credential identifier width.
	credentialIDBytes = 16
	// credentialIDHexLength is that identifier's lowercase hex encoding.
	credentialIDHexLength = credentialIDBytes * 2
)

// Sentinel errors returned by VaultService. Callers compare with errors.Is
// rather than by message, and the set is part of the package's contract.
var (
	// ErrVaultNotUnlocked means the operation requires an unlocked vault.
	ErrVaultNotUnlocked = errors.New("vault is not unlocked")
	// ErrVaultAlreadyUnlocked means Create or Open was called on an already
	// unlocked service.
	ErrVaultAlreadyUnlocked = errors.New("vault is already unlocked")
	// ErrInvalidMasterPassword means an empty master password was supplied.
	ErrInvalidMasterPassword = errors.New(
		"master password must not be empty",
	)
	// ErrInvalidVaultData means authenticated plaintext failed schema
	// validation: bad JSON, unknown fields, a malformed credential ID, or
	// timestamps out of order.
	ErrInvalidVaultData = errors.New("invalid vault data")
	// ErrUnsupportedVaultVersion means the vault was written by a newer
	// build. It is deliberately distinct from corruption.
	ErrUnsupportedVaultVersion = errors.New(
		"unsupported vault data version",
	)
	// ErrInvalidCredential means a credential failed input validation.
	ErrInvalidCredential = errors.New("invalid credential")
	// ErrCredentialNotFound means no credential matched the supplied ID.
	ErrCredentialNotFound = errors.New("credential not found")
	// ErrUnsavedChanges means Lock was refused because it would have
	// discarded in-memory changes. Save or call DiscardAndLock explicitly.
	ErrUnsavedChanges = errors.New("vault has unsaved changes")
	// ErrAuthentication means the supplied master password or vault key did
	// not authenticate the container. It is re-exported from the storage
	// layer so presentation code can recognize the case without importing
	// storage, which the dependency rule forbids.
	ErrAuthentication = storage.ErrAuthentication
	// ErrDuressAlreadyConfigured means a secondary vault already exists. It
	// must be opened and re-keyed rather than silently overwritten, because
	// its user-edited credentials are durable data.
	ErrDuressAlreadyConfigured = errors.New(
		"a duress vault is already configured",
	)
	// ErrDuressPasswordConflict means the proposed password authenticates the
	// other vault. Equal passwords would make the decoy path unreachable.
	ErrDuressPasswordConflict = errors.New(
		"duress and primary passwords must be different",
	)
	// ErrDuressUnavailable means an operation reserved for the primary vault
	// was requested while the decoy vault is active.
	ErrDuressUnavailable = errors.New(
		"operation is unavailable for the active vault",
	)
	// ErrInvalidDuressSeed means the generated decoy data was incomplete.
	ErrInvalidDuressSeed = errors.New("invalid duress vault seed")
)

// VaultStorage is the ciphertext-only persistence boundary used by
// VaultService.
type VaultStorage interface {
	Create(name string, container []byte) (storage.Revision, error)
	Load(name string) ([]byte, storage.Revision, error)
	Save(
		name string,
		container []byte,
		expected storage.Revision,
	) (storage.Revision, error)
	ReplacePassword(
		name string,
		backupContainer, primaryContainer []byte,
		expected storage.Revision,
	) (storage.Revision, error)
	Destroy(name string) error
}

// Service describes the stateful vault operations exposed to callers.
//
// Create persists an empty vault immediately. Credential mutations are kept
// in memory until Save is explicitly called. ChangeMasterPassword always
// persists before adopting the new key session.
type Service interface {
	Create(name string, masterPassword []byte) error
	Reset(name string, masterPassword []byte) error
	Open(name string, masterPassword []byte) error
	OpenWithVaultKey(name string, vaultKey []byte) error
	ExportVaultKey() ([]byte, error)
	Lock() error
	DiscardAndLock()
	IsDirty() bool
	State() domain.VaultState
	IsDuressSession() bool
	PrepareDuressAlert(
		recipientPublicKey, pairingSecret, deviceID []byte,
	) (DuressAlertRecords, error)
	Save() error
	RestoreSnapshot(snapshot domain.Vault) error
	ChangeMasterPassword(newMasterPassword []byte) error
	ConfigureDuressVault(
		masterPassword []byte,
		credentials []domain.Credential,
	) error
	AddCredential(credential domain.Credential) (domain.Credential, error)
	UpdateCredential(credential domain.Credential) (domain.Credential, error)
	DeleteCredential(id string) error
	Search(query string) ([]domain.Credential, error)
	Credentials() ([]domain.Credential, error)
	Snapshot() (domain.Vault, error)
}

// VaultService protects all mutable state with a mutex. It contains no global
// mutable state and never stores a master password.
type VaultService struct {
	mu       sync.Mutex
	store    VaultStorage
	now      func() time.Time
	state    domain.VaultState
	name     string
	primary  string
	duress   bool
	vault    *domain.Vault
	session  *storage.Session
	revision storage.Revision
	dirty    bool
}

// NewVaultService creates a service with the system clock.
func NewVaultService(store VaultStorage) *VaultService {
	return NewVaultServiceWithClock(store, time.Now)
}

// NewVaultServiceWithClock creates a service with an injectable clock.
func NewVaultServiceWithClock(
	store VaultStorage,
	now func() time.Time,
) *VaultService {
	if now == nil {
		now = time.Now
	}
	return &VaultService{
		store: store,
		now:   now,
		state: domain.VaultClosed,
	}
}

// State returns the current lifecycle state.
func (service *VaultService) State() domain.VaultState {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.state
}

// IsDirty reports whether the unlocked in-memory vault has changes that have
// not been committed to the primary vault file.
func (service *VaultService) IsDirty() bool {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.dirty
}

// IsDuressSession reports whether the currently unlocked state belongs to the
// secondary vault. Presentation uses it only to remove controls that would
// disclose the primary vault; ordinary vault content never receives a marker.
func (service *VaultService) IsDuressSession() bool {
	service.mu.Lock()
	defer service.mu.Unlock()
	return service.state == domain.VaultUnlocked && service.duress
}

// Create persists and unlocks a new empty vault.
func (service *VaultService) Create(
	name string,
	masterPassword []byte,
) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.canOpenLocked(masterPassword); err != nil {
		return err
	}
	if service.store == nil {
		return fmt.Errorf("%w: storage is unavailable", ErrInvalidVaultData)
	}
	return service.createLocked(name, masterPassword)
}

// Reset permanently erases an existing vault and creates a new empty one under
// masterPassword.
//
// It is the only way out of a forgotten master password. The vault key is
// derived from that password and nothing else, so the stored credentials are
// unreadable forever and are destroyed along with the file; callers must have
// confirmed that loss with the user before calling this.
//
// Erasure and creation are not one atomic step. If the create half fails, the
// old vault is already gone and the service stays locked, which is the same
// state the user was in before: locked out, with a vault name now free for
// another attempt.
func (service *VaultService) Reset(
	name string,
	masterPassword []byte,
) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.canOpenLocked(masterPassword); err != nil {
		return err
	}
	if service.store == nil {
		return fmt.Errorf("%w: storage is unavailable", ErrInvalidVaultData)
	}
	if err := service.store.Destroy(duressVaultName(name)); err != nil {
		return err
	}
	if err := service.store.Destroy(name); err != nil {
		return err
	}
	return service.createLocked(name, masterPassword)
}

func (service *VaultService) createLocked(
	name string,
	masterPassword []byte,
) error {
	session, err := storage.NewSession(masterPassword)
	if err != nil {
		return err
	}
	now := service.now().UTC()
	vault := &domain.Vault{
		Version:     CurrentVaultVersion,
		Credentials: []domain.Credential{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	container, err := sealVault(session, vault)
	if err != nil {
		session.Clear()
		return err
	}
	revision, createErr := service.store.Create(name, container)
	if createErr != nil &&
		!errors.Is(createErr, storage.ErrDurabilityUncertain) {
		session.Clear()
		return createErr
	}

	service.name = name
	service.primary = name
	service.duress = false
	service.vault = vault
	service.session = session
	service.revision = revision
	service.dirty = false
	service.state = domain.VaultUnlocked
	return createErr
}

// Open loads, authenticates, validates, and unlocks an existing vault.
func (service *VaultService) Open(
	name string,
	masterPassword []byte,
) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.canOpenLocked(masterPassword); err != nil {
		return err
	}
	if service.store == nil {
		return fmt.Errorf("%w: storage is unavailable", ErrInvalidVaultData)
	}

	primary, primaryErr := service.openCandidateLocked(name, masterPassword)
	decoyName := duressVaultName(name)
	decoy, decoyErr := service.openCandidateLocked(
		decoyName,
		masterPassword,
	)

	// When a decoy exists, both containers are authenticated before selecting
	// one. This keeps primary and duress unlock on the same two-KDF path and
	// avoids a conspicuous timing difference at the unlock screen.
	selected := primary
	isDuress := false
	if selected == nil &&
		errors.Is(primaryErr, storage.ErrAuthentication) &&
		decoy != nil {
		selected = decoy
		isDuress = true
		decoy = nil
	}
	clearOpenedVault(decoy)
	if selected == nil {
		switch {
		case primaryErr != nil &&
			!errors.Is(primaryErr, storage.ErrAuthentication):
			return primaryErr
		case decoyErr != nil &&
			!errors.Is(decoyErr, storage.ErrAuthentication) &&
			!errors.Is(decoyErr, storage.ErrVaultNotFound):
			return decoyErr
		default:
			return ErrAuthentication
		}
	}

	service.name = selected.name
	service.primary = name
	service.duress = isDuress
	service.vault = selected.vault
	service.session = selected.session
	service.revision = selected.revision
	service.dirty = false
	service.state = domain.VaultUnlocked
	return nil
}

// OpenWithVaultKey unlocks a vault using a previously derived key retrieved
// from OS biometric storage, without any key derivation.
//
// The key must match the salt and KDF parameters in the stored container. If
// it does not — because the master password was changed elsewhere, or the file
// was replaced — this fails with storage.ErrAuthentication exactly as a wrong
// password would, and the caller must fall back to the master password.
func (service *VaultService) OpenWithVaultKey(
	name string,
	vaultKey []byte,
) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.state == domain.VaultUnlocked {
		return ErrVaultAlreadyUnlocked
	}
	if len(vaultKey) == 0 {
		return ErrInvalidMasterPassword
	}
	if service.store == nil {
		return fmt.Errorf("%w: storage is unavailable", ErrInvalidVaultData)
	}

	container, revision, err := service.store.Load(name)
	if err != nil {
		return err
	}
	plaintext, session, err := storage.OpenSessionWithKey(container, vaultKey)
	if err != nil {
		return err
	}
	defer wipe(plaintext)

	var vault domain.Vault
	if err := decodeVaultJSON(plaintext, &vault); err != nil {
		session.Clear()
		return err
	}
	if err := validateVault(&vault); err != nil {
		session.Clear()
		return err
	}
	if vault.Credentials == nil {
		vault.Credentials = []domain.Credential{}
	}

	service.name = name
	service.primary = name
	service.duress = false
	service.vault = &vault
	service.session = session
	service.revision = revision
	service.dirty = false
	service.state = domain.VaultUnlocked
	return nil
}

// ExportVaultKey returns a copy of the unlocked session's derived vault key so
// it can be enrolled into OS biometric storage. The caller must wipe it.
//
// This is the only path by which key material leaves the service, and it
// exports the per-vault derived key, never the master password. See
// docs/adr/0013-biometric-unlock.md.
func (service *VaultService) ExportVaultKey() ([]byte, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	if service.duress {
		return nil, ErrDuressUnavailable
	}
	return service.session.ExportKey()
}

func (service *VaultService) canOpenLocked(masterPassword []byte) error {
	if service.state == domain.VaultUnlocked {
		return ErrVaultAlreadyUnlocked
	}
	if len(masterPassword) == 0 {
		return ErrInvalidMasterPassword
	}
	return nil
}

// Lock clears credentials and the derived-key session only when doing so
// cannot discard unsaved changes.
func (service *VaultService) Lock() error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.dirty {
		return ErrUnsavedChanges
	}
	service.discardAndLockLocked()
	return nil
}

// DiscardAndLock explicitly discards any unsaved changes and locks the vault.
func (service *VaultService) DiscardAndLock() {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.discardAndLockLocked()
}

func (service *VaultService) discardAndLockLocked() {
	if service.session != nil {
		service.session.Clear()
		service.session = nil
	}
	clearVault(service.vault)
	service.vault = nil
	service.revision = storage.Revision{}
	service.dirty = false
	if service.state != domain.VaultClosed {
		service.state = domain.VaultLocked
	}
}

// Save seals the current in-memory snapshot with a fresh nonce and atomically
// persists it through the configured storage implementation.
func (service *VaultService) Save() error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return err
	}

	container, err := sealVault(service.session, service.vault)
	if err != nil {
		return err
	}
	revision, saveErr := service.store.Save(
		service.name,
		container,
		service.revision,
	)
	if saveErr == nil ||
		errors.Is(saveErr, storage.ErrDurabilityUncertain) {
		service.revision = revision
		service.dirty = false
	}
	return saveErr
}

// RestoreSnapshot replaces a dirty in-memory vault with an exact snapshot
// captured while the service was clean. It does not write to storage or alter
// the persisted revision. Presentation controllers use this to make an
// immediate mutation transactional when its following Save fails.
func (service *VaultService) RestoreSnapshot(snapshot domain.Vault) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return err
	}
	if !service.dirty {
		return nil
	}

	candidate := cloneVault(&snapshot)
	if err := validateVault(candidate); err != nil {
		clearVault(candidate)
		return err
	}
	if err := validateVaultSize(candidate); err != nil {
		clearVault(candidate)
		return err
	}
	clearVault(service.vault)
	service.vault = candidate
	service.dirty = false
	return nil
}

// ChangeMasterPassword creates a fresh salt and derived-key session, persists
// ciphertext under that new key, and only then clears and replaces the old
// session. A failed save leaves the old session fully usable.
func (service *VaultService) ChangeMasterPassword(
	newMasterPassword []byte,
) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return err
	}
	if len(newMasterPassword) == 0 {
		return ErrInvalidMasterPassword
	}
	if err := service.ensurePasswordDoesNotOpenOtherVaultLocked(
		newMasterPassword,
	); err != nil {
		return err
	}

	parameters, err := service.session.Parameters()
	if err != nil {
		return err
	}
	replacement, err := storage.NewSessionWithParameters(
		newMasterPassword,
		parameters,
	)
	if err != nil {
		return err
	}
	backupContainer, err := sealVault(replacement, service.vault)
	if err != nil {
		replacement.Clear()
		return err
	}
	primaryContainer, err := sealVault(replacement, service.vault)
	if err != nil {
		replacement.Clear()
		return err
	}
	revision, replaceErr := service.store.ReplacePassword(
		service.name,
		backupContainer,
		primaryContainer,
		service.revision,
	)
	if replaceErr != nil &&
		!errors.Is(replaceErr, storage.ErrDurabilityUncertain) {
		replacement.Clear()
		return replaceErr
	}

	previous := service.session
	service.session = replacement
	service.revision = revision
	service.dirty = false
	previous.Clear()
	return replaceErr
}

// AddCredential validates and inserts a credential with a random 128-bit ID.
func (service *VaultService) AddCredential(
	credential domain.Credential,
) (domain.Credential, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return domain.Credential{}, err
	}
	if err := validateCredentialInput(credential); err != nil {
		return domain.Credential{}, err
	}

	id, err := service.uniqueIDLocked()
	if err != nil {
		return domain.Credential{}, err
	}
	now := service.now().UTC()
	if now.Before(service.vault.UpdatedAt) {
		now = service.vault.UpdatedAt
	}
	credential.ID = id
	credential.CreatedAt = now
	credential.UpdatedAt = now
	credential.Tags = cloneStrings(credential.Tags)
	candidate := cloneVault(service.vault)
	candidate.Credentials = append(
		candidate.Credentials,
		credential,
	)
	candidate.UpdatedAt = now
	if err := validateVaultSize(candidate); err != nil {
		return domain.Credential{}, err
	}
	service.vault = candidate
	service.dirty = true
	return cloneCredential(credential), nil
}

// UpdateCredential replaces the mutable fields of an existing credential
// while preserving its ID and creation timestamp.
func (service *VaultService) UpdateCredential(
	credential domain.Credential,
) (domain.Credential, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return domain.Credential{}, err
	}
	if credential.ID == "" {
		return domain.Credential{}, fmt.Errorf(
			"%w: ID is required",
			ErrInvalidCredential,
		)
	}
	if err := validateCredentialInput(credential); err != nil {
		return domain.Credential{}, err
	}

	for index := range service.vault.Credentials {
		existing := service.vault.Credentials[index]
		if existing.ID != credential.ID {
			continue
		}
		now := service.now().UTC()
		if now.Before(service.vault.UpdatedAt) {
			now = service.vault.UpdatedAt
		}
		credential.ID = existing.ID
		credential.CreatedAt = existing.CreatedAt
		credential.UpdatedAt = now
		credential.Tags = cloneStrings(credential.Tags)
		candidate := cloneVault(service.vault)
		candidate.Credentials[index] = credential
		candidate.UpdatedAt = now
		if err := validateVaultSize(candidate); err != nil {
			return domain.Credential{}, err
		}
		service.vault = candidate
		service.dirty = true
		return cloneCredential(credential), nil
	}
	return domain.Credential{}, ErrCredentialNotFound
}

// DeleteCredential removes one credential by ID.
func (service *VaultService) DeleteCredential(id string) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return err
	}
	if id == "" {
		return ErrCredentialNotFound
	}

	for index := range service.vault.Credentials {
		if service.vault.Credentials[index].ID != id {
			continue
		}
		candidate := cloneVault(service.vault)
		clearCredential(&candidate.Credentials[index])
		copy(
			candidate.Credentials[index:],
			candidate.Credentials[index+1:],
		)
		last := len(candidate.Credentials) - 1
		// The copied last entry temporarily shares its Tags backing array
		// with the shifted destination, so drop the duplicate without
		// clearing through that shared slice.
		candidate.Credentials[last] = domain.Credential{}
		candidate.Credentials = candidate.Credentials[:last]
		now := service.now().UTC()
		if now.Before(service.vault.UpdatedAt) {
			now = service.vault.UpdatedAt
		}
		candidate.UpdatedAt = now
		if err := validateVaultSize(candidate); err != nil {
			return err
		}
		service.vault = candidate
		service.dirty = true
		return nil
	}
	return ErrCredentialNotFound
}

// Search performs a case-insensitive substring search across non-secret
// descriptive fields and returns safe copies. An empty query returns all.
func (service *VaultService) Search(
	query string,
) ([]domain.Credential, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return nil, err
	}

	needle := strings.ToLower(strings.TrimSpace(query))
	results := make([]domain.Credential, 0)
	// Index rather than range-by-value: a Credential carries plaintext, and
	// each copy is another copy of a secret to reason about.
	for index := range service.vault.Credentials {
		credential := &service.vault.Credentials[index]
		if needle == "" || credentialMatches(credential, needle) {
			results = append(results, cloneCredential(*credential))
		}
	}
	return results, nil
}

// Credentials returns safe copies of all credentials.
func (service *VaultService) Credentials() ([]domain.Credential, error) {
	return service.Search("")
}

// Snapshot returns a deep copy of the current vault.
func (service *VaultService) Snapshot() (domain.Vault, error) {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return domain.Vault{}, err
	}

	snapshot := *service.vault
	snapshot.Credentials = cloneCredentials(service.vault.Credentials)
	return snapshot, nil
}

func (service *VaultService) requireUnlockedLocked() error {
	if service.state != domain.VaultUnlocked ||
		service.vault == nil ||
		service.session == nil {
		return ErrVaultNotUnlocked
	}
	return nil
}

func (service *VaultService) uniqueIDLocked() (string, error) {
	return uniqueCredentialID(service.vault.Credentials)
}

func sealVault(
	session *storage.Session,
	vault *domain.Vault,
) ([]byte, error) {
	plaintext, err := json.Marshal(vault)
	if err != nil {
		return nil, fmt.Errorf("encode vault JSON: %w", err)
	}
	defer wipe(plaintext)
	return session.Seal(plaintext)
}

// decodeVaultJSON decodes exactly the documented v1 schema. Unknown fields
// and trailing data are rejected so that the accepted input matches
// docs/VAULT_FORMAT.md instead of silently discarding unrecognized content.
func decodeVaultJSON(plaintext []byte, vault *domain.Vault) error {
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(vault); err != nil {
		return fmt.Errorf("%w: decode JSON", ErrInvalidVaultData)
	}
	if decoder.More() {
		return fmt.Errorf("%w: trailing JSON data", ErrInvalidVaultData)
	}
	return nil
}

// validateCredentialID enforces the documented 128-bit lowercase-hex ID that
// AddCredential generates, so a decoded vault cannot carry arbitrary IDs.
func validateCredentialID(id string) error {
	if id == "" {
		return errors.New("credential ID is required")
	}
	if len(id) != credentialIDHexLength {
		return errors.New("credential ID must be 32 lowercase hex characters")
	}
	for index := 0; index < len(id); index++ {
		character := id[index]
		isDigit := character >= '0' && character <= '9'
		isLowerHex := character >= 'a' && character <= 'f'
		if !isDigit && !isLowerHex {
			return errors.New(
				"credential ID must be 32 lowercase hex characters",
			)
		}
	}
	return nil
}

func validateVaultSize(vault *domain.Vault) error {
	plaintext, err := json.Marshal(vault)
	if err != nil {
		return fmt.Errorf("encode vault JSON: %w", err)
	}
	defer wipe(plaintext)
	if len(plaintext) > storage.MaxPlaintextLength {
		return storage.ErrPlaintextTooLarge
	}
	return nil
}

func validateVault(vault *domain.Vault) error {
	if vault.Version > CurrentVaultVersion {
		return fmt.Errorf(
			"%w: version %d",
			ErrUnsupportedVaultVersion,
			vault.Version,
		)
	}
	if vault.Version != CurrentVaultVersion {
		return fmt.Errorf(
			"%w: invalid version %d",
			ErrInvalidVaultData,
			vault.Version,
		)
	}
	if vault.CreatedAt.IsZero() || vault.UpdatedAt.IsZero() {
		return fmt.Errorf(
			"%w: timestamps are required",
			ErrInvalidVaultData,
		)
	}
	if vault.CreatedAt.After(vault.UpdatedAt) {
		return fmt.Errorf(
			"%w: vault timestamps are out of order",
			ErrInvalidVaultData,
		)
	}

	ids := make(map[string]struct{}, len(vault.Credentials))
	for index := range vault.Credentials {
		credential := &vault.Credentials[index]
		if err := validateCredentialID(credential.ID); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidVaultData, err)
		}
		if _, exists := ids[credential.ID]; exists {
			return fmt.Errorf(
				"%w: duplicate credential ID",
				ErrInvalidVaultData,
			)
		}
		ids[credential.ID] = struct{}{}
		if err := validateCredentialInput(*credential); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidVaultData, err)
		}
		if credential.CreatedAt.IsZero() || credential.UpdatedAt.IsZero() {
			return fmt.Errorf(
				"%w: credential timestamps are required",
				ErrInvalidVaultData,
			)
		}
		if credential.CreatedAt.After(credential.UpdatedAt) ||
			credential.CreatedAt.Before(vault.CreatedAt) ||
			credential.UpdatedAt.After(vault.UpdatedAt) {
			return fmt.Errorf(
				"%w: credential timestamps are out of order",
				ErrInvalidVaultData,
			)
		}
		credential.Tags = cloneStrings(credential.Tags)
	}
	return nil
}

func validateCredentialInput(credential domain.Credential) error {
	if strings.TrimSpace(credential.Title) == "" {
		return fmt.Errorf("%w: title is required", ErrInvalidCredential)
	}
	if credential.Password == "" {
		return fmt.Errorf("%w: password is required", ErrInvalidCredential)
	}
	return nil
}

func credentialMatches(
	credential *domain.Credential,
	needle string,
) bool {
	fields := []string{
		credential.Title,
		credential.Username,
		credential.URL,
		credential.Notes,
	}
	fields = append(fields, credential.Tags...)
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), needle) {
			return true
		}
	}
	return false
}

func cloneCredential(credential domain.Credential) domain.Credential {
	credential.Tags = cloneStrings(credential.Tags)
	return credential
}

func cloneCredentials(
	credentials []domain.Credential,
) []domain.Credential {
	if credentials == nil {
		return nil
	}
	cloned := make([]domain.Credential, len(credentials))
	for index := range credentials {
		cloned[index] = cloneCredential(credentials[index])
	}
	return cloned
}

func cloneVault(vault *domain.Vault) *domain.Vault {
	if vault == nil {
		return nil
	}
	cloned := *vault
	cloned.Credentials = cloneCredentials(vault.Credentials)
	return &cloned
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string(nil), values...)
}

func clearVault(vault *domain.Vault) {
	if vault == nil {
		return
	}
	for index := range vault.Credentials {
		clearCredential(&vault.Credentials[index])
	}
	vault.Credentials = nil
	vault.Version = 0
	vault.CreatedAt = time.Time{}
	vault.UpdatedAt = time.Time{}
}

func clearCredential(credential *domain.Credential) {
	if credential == nil {
		return
	}
	credential.ID = ""
	credential.Title = ""
	credential.Username = ""
	credential.Password = ""
	credential.URL = ""
	credential.Notes = ""
	for index := range credential.Tags {
		credential.Tags[index] = ""
	}
	credential.Tags = nil
	credential.CreatedAt = time.Time{}
	credential.UpdatedAt = time.Time{}
}

func wipe(data []byte) {
	for index := range data {
		data[index] = 0
	}
	runtime.KeepAlive(data)
}

var _ Service = (*VaultService)(nil)
