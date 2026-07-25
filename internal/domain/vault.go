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

const (
	VaultClosed VaultState = iota
	VaultLocked
	VaultUnlocked
)
