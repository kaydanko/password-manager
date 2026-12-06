package application

import (
	"errors"
	"testing"

	"passwordmanager/internal/domain"
	"passwordmanager/internal/storage"
)

func TestDuressVaultOpensBelievableEditablePersistentData(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultService(store)
	primaryPassword := []byte("primary master password")
	duressPassword := []byte("calm alternate password")

	if err := service.Create("vault.pmv", primaryPassword); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if service.IsDuressSession() {
		t.Fatal("new primary vault reported a duress session")
	}
	real, err := service.AddCredential(domain.Credential{
		Title:    "Private banking",
		Username: "real-user",
		Password: "real-secret",
	})
	if err != nil {
		t.Fatalf("AddCredential(real): %v", err)
	}
	if err := service.Save(); err != nil {
		t.Fatalf("Save(real): %v", err)
	}

	seed := testDuressSeed()
	if err := service.ConfigureDuressVault(
		duressPassword,
		seed,
	); err != nil {
		t.Fatalf("ConfigureDuressVault: %v", err)
	}
	if _, exists := store.files[duressVaultName("vault.pmv")]; !exists {
		t.Fatal("ConfigureDuressVault did not create the secondary PMV1 file")
	}
	primarySnapshot, err := service.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot(primary): %v", err)
	}
	if len(primarySnapshot.Credentials) != 1 ||
		primarySnapshot.Credentials[0].ID != real.ID {
		t.Fatal("configuring duress access changed the open primary vault")
	}

	service.DiscardAndLock()
	if err := service.Open("vault.pmv", duressPassword); err != nil {
		t.Fatalf("Open(duress): %v", err)
	}
	if !service.IsDuressSession() {
		t.Fatal("duress password did not mark the secondary session")
	}
	decoy, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials(decoy): %v", err)
	}
	if len(decoy) != len(seed) {
		t.Fatalf("decoy credential count = %d, want %d", len(decoy), len(seed))
	}
	for _, credential := range decoy {
		if credential.Title == "Private banking" ||
			credential.Username == "real-user" ||
			credential.Password == "real-secret" {
			t.Fatal("decoy data contains a primary-vault value")
		}
		if credential.ID == "" || credential.Title == "" ||
			credential.Password == "" ||
			credential.UpdatedAt.Before(credential.CreatedAt) {
			t.Fatalf("invalid generated decoy credential: %#v", credential)
		}
	}

	edited := decoy[0]
	edited.Title = "Personal Google account"
	edited.Password = "user-edited-decoy-secret"
	if _, err := service.UpdateCredential(edited); err != nil {
		t.Fatalf("UpdateCredential(decoy): %v", err)
	}
	if err := service.Save(); err != nil {
		t.Fatalf("Save(decoy): %v", err)
	}
	service.DiscardAndLock()

	if err := service.Open("vault.pmv", duressPassword); err != nil {
		t.Fatalf("Open(edited duress): %v", err)
	}
	reopenedDecoy, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials(edited decoy): %v", err)
	}
	if reopenedDecoy[0].Title != edited.Title ||
		reopenedDecoy[0].Password != edited.Password {
		t.Fatal("user edits to the decoy vault did not persist")
	}
	if _, err := service.ExportVaultKey(); !errors.Is(
		err,
		ErrDuressUnavailable,
	) {
		t.Fatalf("ExportVaultKey(decoy) error = %v, want ErrDuressUnavailable", err)
	}

	service.DiscardAndLock()
	if err := service.Open("vault.pmv", primaryPassword); err != nil {
		t.Fatalf("Open(primary): %v", err)
	}
	if service.IsDuressSession() {
		t.Fatal("primary password reported a duress session")
	}
	reopenedPrimary, err := service.Credentials()
	if err != nil {
		t.Fatalf("Credentials(primary): %v", err)
	}
	if len(reopenedPrimary) != 1 ||
		reopenedPrimary[0].ID != real.ID ||
		reopenedPrimary[0].Password != "real-secret" {
		t.Fatal("editing the decoy vault changed the primary vault")
	}
}

func TestDuressPasswordsCannotCollideOrOverwriteEditedVault(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultService(store)
	primaryPassword := []byte("primary master password")
	duressPassword := []byte("calm alternate password")
	if err := service.Create("vault.pmv", primaryPassword); err != nil {
		t.Fatalf("Create: %v", err)
	}

	if err := service.ConfigureDuressVault(
		primaryPassword,
		testDuressSeed(),
	); !errors.Is(err, ErrDuressPasswordConflict) {
		t.Fatalf("same-password setup error = %v, want conflict", err)
	}
	if _, exists := store.files[duressVaultName("vault.pmv")]; exists {
		t.Fatal("same-password setup created a duress vault")
	}
	if err := service.ConfigureDuressVault(
		duressPassword,
		testDuressSeed(),
	); err != nil {
		t.Fatalf("ConfigureDuressVault: %v", err)
	}
	if err := service.ConfigureDuressVault(
		[]byte("replacement pressure password"),
		testDuressSeed(),
	); !errors.Is(err, ErrDuressAlreadyConfigured) {
		t.Fatalf("second setup error = %v, want already configured", err)
	}
	if err := service.ChangeMasterPassword(
		duressPassword,
	); !errors.Is(err, ErrDuressPasswordConflict) {
		t.Fatalf("primary rekey collision error = %v, want conflict", err)
	}

	service.DiscardAndLock()
	if err := service.Open("vault.pmv", duressPassword); err != nil {
		t.Fatalf("Open(duress): %v", err)
	}
	if err := service.ChangeMasterPassword(
		primaryPassword,
	); !errors.Is(err, ErrDuressPasswordConflict) {
		t.Fatalf("duress rekey collision error = %v, want conflict", err)
	}
}

func TestResetRemovesPrimaryAndDuressVaults(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultService(store)
	if err := service.Create(
		"vault.pmv",
		[]byte("primary master password"),
	); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := service.ConfigureDuressVault(
		[]byte("calm alternate password"),
		testDuressSeed(),
	); err != nil {
		t.Fatalf("ConfigureDuressVault: %v", err)
	}
	service.DiscardAndLock()

	if err := service.Reset(
		"vault.pmv",
		[]byte("new primary password"),
	); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, _, err := store.Load(
		duressVaultName("vault.pmv"),
	); !errors.Is(err, storage.ErrVaultNotFound) {
		t.Fatalf("Load(duress after reset) error = %v, want not found", err)
	}
}

func TestDuressFallbackDoesNotHideInvalidPrimaryVault(t *testing.T) {
	store := newMemoryStore()
	service := NewVaultService(store)
	if err := service.Create(
		"vault.pmv",
		[]byte("primary master password"),
	); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := service.ConfigureDuressVault(
		[]byte("calm alternate password"),
		testDuressSeed(),
	); err != nil {
		t.Fatalf("ConfigureDuressVault: %v", err)
	}
	service.DiscardAndLock()
	store.files["vault.pmv"] = []byte("not a PMV1 container")

	err := service.Open(
		"vault.pmv",
		[]byte("calm alternate password"),
	)
	if !errors.Is(err, storage.ErrInvalidFormat) {
		t.Fatalf("Open with invalid primary error = %v, want invalid format", err)
	}
	if service.State() == domain.VaultUnlocked {
		t.Fatal("invalid primary file fell back to the decoy vault")
	}
}

func testDuressSeed() []domain.Credential {
	titles := []string{
		"Google", "Microsoft", "Amazon", "Netflix", "Spotify",
		"GitHub", "Dropbox", "Reddit", "Steam", "Home Wi-Fi",
	}
	credentials := make([]domain.Credential, 0, len(titles))
	for _, title := range titles {
		credentials = append(credentials, domain.Credential{
			Title:    title,
			Username: "synthetic-user",
			Password: "synthetic-password-" + title,
			URL:      "https://service.invalid",
			Tags:     []string{"personal"},
			Notes:    "Synthetic entry",
		})
	}
	return credentials
}
