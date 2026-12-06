// Package domain contains the entities and lifecycle state of a vault.
//
// It is the innermost layer: it imports no other internal package and no
// third-party package, so it stays portable across any storage or interface
// choice. tests/architecture_test.go enforces both properties.
package domain

import "time"

// Credential contains the secret and descriptive data for one vault entry.
type Credential struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	URL       string    `json:"url"`
	Notes     string    `json:"notes"`
	Tags      []string  `json:"tags"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
