// Package application coordinates the in-memory vault, encryption session,
// and durable ciphertext storage.
package application

import (
	"crypto/rand"
	"encoding/hex"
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

const CurrentVaultVersion uint32 = 1

var (
	ErrVaultNotUnlocked      = errors.New("vault is not unlocked")
	ErrVaultAlreadyUnlocked  = errors.New("vault is already unlocked")
	ErrInvalidMasterPassword = errors.New(
		"master password must not be empty",
	)
	ErrInvalidVaultData        = errors.New("invalid vault data")
	ErrUnsupportedVaultVersion = errors.New(
		"unsupported vault data version",
	)
	ErrInvalidCredential  = errors.New("invalid credential")
	ErrCredentialNotFound = errors.New("credential not found")
	ErrUnsavedChanges     = errors.New("vault has unsaved changes")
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
}

// Service describes the stateful vault operations exposed to callers.
//
// Create persists an empty vault immediately. Credential mutations are kept
// in memory until Save is explicitly called. ChangeMasterPassword always
// persists before adopting the new key session.
type Service interface {
	Create(name string, masterPassword []byte) error
	Open(name string, masterPassword []byte) error
	Lock() error
	DiscardAndLock()
	IsDirty() bool
	State() domain.VaultState
	Save() error
	RestoreSnapshot(snapshot domain.Vault) error
	ChangeMasterPassword(newMasterPassword []byte) error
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

	container, revision, err := service.store.Load(name)
	if err != nil {
		return err
	}
	plaintext, session, err := storage.OpenSession(container, masterPassword)
	if err != nil {
		return err
	}
	defer wipe(plaintext)

	var vault domain.Vault
	if err := json.Unmarshal(plaintext, &vault); err != nil {
		session.Clear()
		return fmt.Errorf("%w: decode JSON", ErrInvalidVaultData)
	}
	if err := validateVault(&vault); err != nil {
		session.Clear()
		return err
	}
	if vault.Credentials == nil {
		vault.Credentials = []domain.Credential{}
	}

	service.name = name
	service.vault = &vault
	service.session = session
	service.revision = revision
	service.dirty = false
	service.state = domain.VaultUnlocked
	return nil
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
	for _, credential := range service.vault.Credentials {
		if needle == "" || credentialMatches(credential, needle) {
			results = append(results, cloneCredential(credential))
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
	for attempt := 0; attempt < 16; attempt++ {
		randomBytes := make([]byte, 16)
		if _, err := rand.Read(randomBytes); err != nil {
			return "", fmt.Errorf("generate credential ID: %w", err)
		}
		id := hex.EncodeToString(randomBytes)
		found := false
		for _, credential := range service.vault.Credentials {
			if credential.ID == id {
				found = true
				break
			}
		}
		if !found {
			return id, nil
		}
	}
	return "", errors.New("generate credential ID: too many collisions")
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
		if credential.ID == "" {
			return fmt.Errorf(
				"%w: credential ID is required",
				ErrInvalidVaultData,
			)
		}
		if _, exists := ids[credential.ID]; exists {
			return fmt.Errorf(
				"%w: duplicate credential ID",
				ErrInvalidVaultData,
			)
		}
		ids[credential.ID] = struct{}{}
		if err := validateCredentialInput(*credential); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidVaultData, err)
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
	credential domain.Credential,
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
	for index, credential := range credentials {
		cloned[index] = cloneCredential(credential)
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
