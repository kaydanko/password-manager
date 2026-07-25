package domain

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestCredentialJSONContractAndRoundTrip(t *testing.T) {
	t.Parallel()

	createdAt := time.Date(2026, time.January, 2, 3, 4, 5, 600, time.UTC)
	updatedAt := time.Date(2026, time.February, 3, 4, 5, 6, 700, time.UTC)
	original := Credential{
		ID:        "credential-1",
		Title:     "Example",
		Username:  "alice",
		Password:  "correct horse battery staple",
		URL:       "https://example.test/login",
		Notes:     "Personal account",
		Tags:      []string{"personal", "example"},
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
	}

	encoded := marshalAndAssertJSONFields(t, original, []string{
		"id",
		"title",
		"username",
		"password",
		"url",
		"notes",
		"tags",
		"created_at",
		"updated_at",
	})

	var decoded Credential
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Credential) error = %v", err)
	}
	if !reflect.DeepEqual(decoded, original) {
		t.Fatalf("Credential JSON round trip = %#v, want %#v", decoded, original)
	}
}

func TestVaultJSONContractAndRoundTrip(t *testing.T) {
	t.Parallel()

	createdAt := time.Date(2026, time.March, 4, 5, 6, 7, 800, time.UTC)
	updatedAt := time.Date(2026, time.April, 5, 6, 7, 8, 900, time.UTC)
	original := Vault{
		Version: 2,
		Credentials: []Credential{
			{
				ID:        "credential-2",
				Title:     "Nested credential",
				Username:  "bob",
				Password:  "secret",
				URL:       "https://vault.test",
				Notes:     "Nested in vault",
				Tags:      []string{"work"},
				CreatedAt: createdAt,
				UpdatedAt: updatedAt,
			},
		},
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
	}

	encoded := marshalAndAssertJSONFields(t, original, []string{
		"version",
		"credentials",
		"created_at",
		"updated_at",
	})

	var decoded Vault
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Vault) error = %v", err)
	}
	if !reflect.DeepEqual(decoded, original) {
		t.Fatalf("Vault JSON round trip = %#v, want %#v", decoded, original)
	}
}

func TestSettingsJSONContractAndRoundTrip(t *testing.T) {
	t.Parallel()

	original := Settings{
		AutoLockTimeoutSeconds:       300,
		ClipboardClearTimeoutSeconds: 45,
	}

	encoded := marshalAndAssertJSONFields(t, original, []string{
		"auto_lock_timeout_seconds",
		"clipboard_clear_timeout_seconds",
	})

	var decoded Settings
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(Settings) error = %v", err)
	}
	if decoded != original {
		t.Fatalf("Settings JSON round trip = %#v, want %#v", decoded, original)
	}
}

func TestVaultStateNumericValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		state    VaultState
		want     int
		wantJSON string
	}{
		{name: "closed", state: VaultClosed, want: 0, wantJSON: "0"},
		{name: "locked", state: VaultLocked, want: 1, wantJSON: "1"},
		{name: "unlocked", state: VaultUnlocked, want: 2, wantJSON: "2"},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := int(test.state); got != test.want {
				t.Fatalf("%s numeric value = %d, want %d", test.name, got, test.want)
			}

			encoded, err := json.Marshal(test.state)
			if err != nil {
				t.Fatalf("json.Marshal(%s) error = %v", test.name, err)
			}
			if got := string(encoded); got != test.wantJSON {
				t.Fatalf("json.Marshal(%s) = %s, want %s", test.name, got, test.wantJSON)
			}

			var decoded VaultState
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatalf("json.Unmarshal(%s) error = %v", test.name, err)
			}
			if decoded != test.state {
				t.Fatalf("%s JSON round trip = %d, want %d", test.name, decoded, test.state)
			}
		})
	}
}

func marshalAndAssertJSONFields(t *testing.T, value any, expectedFields []string) []byte {
	t.Helper()

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal(%T) error = %v", value, err)
	}

	var object map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatalf("json.Unmarshal(%T fields) error = %v", value, err)
	}

	actualFields := make([]string, 0, len(object))
	for field := range object {
		actualFields = append(actualFields, field)
	}
	sort.Strings(actualFields)

	expectedFields = append([]string(nil), expectedFields...)
	sort.Strings(expectedFields)
	if !reflect.DeepEqual(actualFields, expectedFields) {
		t.Fatalf("%T JSON fields = %v, want %v", value, actualFields, expectedFields)
	}

	return encoded
}
