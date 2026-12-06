package application

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/storage"
)

const (
	duressVaultSuffix = ".local"
	minDuressEntries  = 8
)

type openedVault struct {
	name     string
	vault    *domain.Vault
	session  *storage.Session
	revision storage.Revision
}

func duressVaultName(primaryName string) string {
	return primaryName + duressVaultSuffix
}

func (service *VaultService) openCandidateLocked(
	name string,
	masterPassword []byte,
) (*openedVault, error) {
	container, revision, err := service.store.Load(name)
	if err != nil {
		return nil, err
	}
	plaintext, session, err := storage.OpenSession(container, masterPassword)
	if err != nil {
		return nil, err
	}
	defer wipe(plaintext)

	var vault domain.Vault
	if err := decodeVaultJSON(plaintext, &vault); err != nil {
		session.Clear()
		return nil, err
	}
	if err := validateVault(&vault); err != nil {
		session.Clear()
		return nil, err
	}
	if vault.Credentials == nil {
		vault.Credentials = []domain.Credential{}
	}
	return &openedVault{
		name:     name,
		vault:    &vault,
		session:  session,
		revision: revision,
	}, nil
}

func clearOpenedVault(opened *openedVault) {
	if opened == nil {
		return
	}
	if opened.session != nil {
		opened.session.Clear()
	}
	clearVault(opened.vault)
	opened.vault = nil
	opened.session = nil
}

// ConfigureDuressVault atomically creates a second PMV1 vault without
// replacing the primary vault that is currently open. The generated seed is
// normalized here so IDs and timestamps stay application-owned.
func (service *VaultService) ConfigureDuressVault(
	masterPassword []byte,
	credentials []domain.Credential,
) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	if err := service.requireUnlockedLocked(); err != nil {
		return err
	}
	if service.duress {
		return ErrDuressUnavailable
	}
	if len(masterPassword) == 0 {
		return ErrInvalidMasterPassword
	}
	if service.store == nil {
		return fmt.Errorf("%w: storage is unavailable", ErrInvalidVaultData)
	}

	decoyName := duressVaultName(service.primary)
	if _, _, err := service.store.Load(decoyName); err == nil {
		return ErrDuressAlreadyConfigured
	} else if !errors.Is(err, storage.ErrVaultNotFound) {
		return err
	}

	matchesPrimary, err := service.passwordAuthenticatesLocked(
		service.primary,
		masterPassword,
	)
	if err != nil {
		return err
	}
	if matchesPrimary {
		return ErrDuressPasswordConflict
	}

	vault, err := service.buildDuressVaultLocked(credentials)
	if err != nil {
		return err
	}
	session, err := storage.NewSession(masterPassword)
	if err != nil {
		clearVault(vault)
		return err
	}
	defer session.Clear()
	container, err := sealVault(session, vault)
	clearVault(vault)
	if err != nil {
		return err
	}
	_, createErr := service.store.Create(decoyName, container)
	return createErr
}

func (service *VaultService) buildDuressVaultLocked(
	seed []domain.Credential,
) (*domain.Vault, error) {
	if len(seed) < minDuressEntries {
		return nil, ErrInvalidDuressSeed
	}

	now := service.now().UTC()
	vault := &domain.Vault{
		Version:     CurrentVaultVersion,
		Credentials: make([]domain.Credential, 0, len(seed)),
		CreatedAt:   now.Add(-420 * 24 * time.Hour),
		UpdatedAt:   now,
	}
	for index := range seed {
		credential := cloneCredential(seed[index])
		credential.Title = strings.TrimSpace(credential.Title)
		if err := validateCredentialInput(credential); err != nil {
			clearVault(vault)
			return nil, fmt.Errorf("%w: %v", ErrInvalidDuressSeed, err)
		}
		id, err := uniqueCredentialID(vault.Credentials)
		if err != nil {
			clearVault(vault)
			return nil, err
		}
		credential.ID = id
		credential.CreatedAt = now.Add(
			-time.Duration((len(seed)-index)*31) * 24 * time.Hour,
		)
		credential.UpdatedAt = credential.CreatedAt.Add(
			time.Duration((index%5)+1) * 24 * time.Hour,
		)
		credential.Tags = cloneStrings(credential.Tags)
		vault.Credentials = append(vault.Credentials, credential)
	}
	if err := validateVault(vault); err != nil {
		clearVault(vault)
		return nil, err
	}
	if err := validateVaultSize(vault); err != nil {
		clearVault(vault)
		return nil, err
	}
	return vault, nil
}

func (service *VaultService) passwordAuthenticatesLocked(
	name string,
	masterPassword []byte,
) (bool, error) {
	container, _, err := service.store.Load(name)
	if err != nil {
		return false, err
	}
	plaintext, session, err := storage.OpenSession(container, masterPassword)
	if err != nil {
		if errors.Is(err, storage.ErrAuthentication) {
			return false, nil
		}
		return false, err
	}
	wipe(plaintext)
	session.Clear()
	return true, nil
}

func (service *VaultService) ensurePasswordDoesNotOpenOtherVaultLocked(
	masterPassword []byte,
) error {
	otherName := service.primary
	if !service.duress {
		otherName = duressVaultName(service.primary)
	}
	matches, err := service.passwordAuthenticatesLocked(
		otherName,
		masterPassword,
	)
	if errors.Is(err, storage.ErrVaultNotFound) && !service.duress {
		return nil
	}
	if err != nil {
		return err
	}
	if matches {
		return ErrDuressPasswordConflict
	}
	return nil
}

func uniqueCredentialID(
	credentials []domain.Credential,
) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		randomBytes := make([]byte, credentialIDBytes)
		if _, err := rand.Read(randomBytes); err != nil {
			return "", fmt.Errorf("generate credential ID: %w", err)
		}
		id := hex.EncodeToString(randomBytes)
		found := false
		for index := range credentials {
			if credentials[index].ID == id {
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
