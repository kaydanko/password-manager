package domain

import "time"

// Vault is the plaintext in-memory representation of a password vault.
type Vault struct {
	Version     uint32       `json:"version"`
	Credentials []Credential `json:"credentials"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// VaultState represents the lifecycle state of a vault.
type VaultState int

// Lifecycle states of a vault.
const (
	// VaultClosed means no vault has been opened in this process yet.
	VaultClosed VaultState = iota
	// VaultLocked means a vault exists but no key session is held.
	VaultLocked
	// VaultUnlocked means a derived-key session is held and credentials are
	// decrypted in memory.
	VaultUnlocked
)
