package bootstrap

import (
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	fynetest "fyne.io/fyne/v2/test"

	"passwordmanager/internal/application"
	"passwordmanager/internal/storage"
	"passwordmanager/internal/ui"
)

type countingCloser struct {
	store *storage.FileStore
	count atomic.Int32
}

func (closer *countingCloser) Close() error {
	closer.count.Add(1)
	return closer.store.Close()
}

type stoppedClipboard struct {
	clears atomic.Int32
	closes atomic.Int32
}

func (*stoppedClipboard) WriteSecret(string, time.Duration) {}

func (clipboard *stoppedClipboard) Clear() {
	clipboard.clears.Add(1)
}

func (clipboard *stoppedClipboard) Close() {
	clipboard.closes.Add(1)
}

func TestRunWithOptionsWiresLifecycleAndCleansUpOnce(
	t *testing.T,
) {
	fyneApp := fynetest.NewApp()
	dataDirectory := t.TempDir()
	store, err := storage.NewFileStore(dataDirectory)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	closer := &countingCloser{store: store}
	firstRun := true
	var ready atomic.Bool

	err = RunWithOptions(Options{
		App:           fyneApp,
		DataDirectory: dataDirectory,
		Service:       application.NewVaultService(store),
		StoreCloser:   closer,
		FirstRun:      &firstRun,
		SkipRun:       true,
		OnReady: func(
			shell *ui.Application,
			hooks LifecycleHooks,
		) {
			ready.Store(true)
			shell.LockForSecurity("Explicit security lock")
			hooks.ExitedForeground()
			hooks.EnteredForeground()
			hooks.Stopped()
			hooks.Stopped()
		},
	})
	if err != nil {
		t.Fatalf("RunWithOptions: %v", err)
	}
	if !ready.Load() {
		t.Fatal("OnReady was not called")
	}
	if got := closer.count.Load(); got != 1 {
		t.Fatalf("store close count = %d, want 1", got)
	}
	if got := store.RootPath(); got != filepath.Clean(dataDirectory) {
		t.Fatalf("store root = %q, want %q", got, dataDirectory)
	}
	fyneApp.Quit()
}

func TestRunWithOptionsRejectsRelativeQADataDirectory(
	t *testing.T,
) {
	fyneApp := fynetest.NewApp()
	err := RunWithOptions(Options{
		App:           fyneApp,
		DataDirectory: "relative/qa-data",
		SkipRun:       true,
	})
	if err == nil {
		t.Fatal("relative QA data directory was accepted")
	}
	fyneApp.Quit()
}

func TestStoppedHookAvoidsNativeClipboardAccess(t *testing.T) {
	fyneApp := fynetest.NewApp()
	dataDirectory := t.TempDir()
	store, err := storage.NewFileStore(dataDirectory)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	closer := &countingCloser{store: store}
	clipboard := &stoppedClipboard{}
	firstRun := true

	err = RunWithOptions(Options{
		App:           fyneApp,
		DataDirectory: dataDirectory,
		Service:       application.NewVaultService(store),
		StoreCloser:   closer,
		Clipboard:     clipboard,
		FirstRun:      &firstRun,
		SkipRun:       true,
		OnReady: func(
			_ *ui.Application,
			hooks LifecycleHooks,
		) {
			hooks.Stopped()
		},
	})
	if err != nil {
		t.Fatalf("RunWithOptions: %v", err)
	}
	if got := clipboard.clears.Load(); got != 0 {
		t.Fatalf(
			"stopped hook cleared native clipboard %d times",
			got,
		)
	}
	if got := clipboard.closes.Load(); got != 1 {
		t.Fatalf("clipboard close count = %d, want 1", got)
	}
	if got := closer.count.Load(); got != 1 {
		t.Fatalf("store close count = %d, want 1", got)
	}
	fyneApp.Quit()
}

func TestQAEnvironmentPermutations(t *testing.T) {
	qaDirectory := filepath.Join(t.TempDir(), "qa")
	productionDirectory := filepath.Join(t.TempDir(), "production")
	fallbackDirectory := filepath.Join(t.TempDir(), "fallback")
	tests := []struct {
		name                          string
		values                        map[string]string
		productionRoot                string
		productionError               error
		productionResolverUnavailable bool
		fallbackRoot                  string
		fallbackError                 error
		wantID                        string
		wantError                     string
		wantApplications              int
		wantProductionCalls           int
		wantFallbackCalls             int
	}{
		{
			name:             "neither selects production",
			values:           map[string]string{},
			wantID:           applicationID,
			wantApplications: 1,
		},
		{
			name: "both select isolated QA",
			values: map[string]string{
				QADataDirectoryEnv: qaDirectory,
				QAExitAfterEnv:     "3s",
			},
			productionRoot:      productionDirectory,
			fallbackRoot:        fallbackDirectory,
			wantID:              qaApplicationID,
			wantApplications:    1,
			wantProductionCalls: 1,
			wantFallbackCalls:   1,
		},
		{
			name: "exit only fails before app creation",
			values: map[string]string{
				QAExitAfterEnv: "3s",
			},
			wantError: "must be set together",
		},
		{
			name: "directory only fails before app creation",
			values: map[string]string{
				QADataDirectoryEnv: qaDirectory,
			},
			wantError: "must be set together",
		},
		{
			name: "relative directory fails before app creation",
			values: map[string]string{
				QADataDirectoryEnv: "relative/qa",
				QAExitAfterEnv:     "3s",
			},
			wantError: "must be an absolute path",
		},
		{
			name: "production resolver unavailable fails closed",
			values: map[string]string{
				QADataDirectoryEnv: qaDirectory,
				QAExitAfterEnv:     "3s",
			},
			productionResolverUnavailable: true,
			wantError:                     "resolver unavailable",
		},
		{
			name: "production resolver error fails closed",
			values: map[string]string{
				QADataDirectoryEnv: qaDirectory,
				QAExitAfterEnv:     "3s",
			},
			productionError:     errors.New("root unavailable"),
			fallbackRoot:        fallbackDirectory,
			wantError:           "root unavailable",
			wantProductionCalls: 1,
		},
		{
			name: "fallback resolver error fails closed",
			values: map[string]string{
				QADataDirectoryEnv: qaDirectory,
				QAExitAfterEnv:     "3s",
			},
			productionRoot:      productionDirectory,
			fallbackError:       errors.New("fallback unavailable"),
			wantError:           "fallback unavailable",
			wantProductionCalls: 1,
			wantFallbackCalls:   1,
		},
		{
			name: "Fyne production root is rejected",
			values: map[string]string{
				QADataDirectoryEnv: productionDirectory,
				QAExitAfterEnv:     "3s",
			},
			productionRoot:      productionDirectory,
			fallbackRoot:        fallbackDirectory,
			wantError:           "Fyne production storage root",
			wantProductionCalls: 1,
		},
		{
			name: "fallback production root is rejected",
			values: map[string]string{
				QADataDirectoryEnv: fallbackDirectory,
				QAExitAfterEnv:     "3s",
			},
			productionRoot:      productionDirectory,
			fallbackRoot:        fallbackDirectory,
			wantError:           "fallback production storage root",
			wantProductionCalls: 1,
			wantFallbackCalls:   1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var createdIDs []string
			var createdApps []fyne.App
			productionCalls := 0
			fallbackCalls := 0
			var productionResolver func() (string, error)
			if !test.productionResolverUnavailable {
				productionResolver = func() (string, error) {
					productionCalls++
					if test.productionError != nil {
						return "", test.productionError
					}
					return test.productionRoot, nil
				}
			}
			options, err := optionsFromEnvironment(
				func(key string) string {
					return test.values[key]
				},
				func(id string) fyne.App {
					createdIDs = append(createdIDs, id)
					created := fynetest.NewApp()
					createdApps = append(createdApps, created)
					return created
				},
				productionResolver,
				func() (string, error) {
					fallbackCalls++
					if test.fallbackError != nil {
						return "", test.fallbackError
					}
					return test.fallbackRoot, nil
				},
			)
			t.Cleanup(func() {
				for _, created := range createdApps {
					created.Quit()
				}
			})

			if test.wantError != "" {
				if err == nil ||
					!strings.Contains(err.Error(), test.wantError) {
					t.Fatalf(
						"error = %v, want containing %q",
						err,
						test.wantError,
					)
				}
			} else if err != nil {
				t.Fatalf("optionsFromEnvironment: %v", err)
			}
			if got := len(createdIDs); got != test.wantApplications {
				t.Fatalf(
					"application creations = %d, want %d",
					got,
					test.wantApplications,
				)
			}
			if productionCalls != test.wantProductionCalls {
				t.Fatalf(
					"production resolver calls = %d, want %d",
					productionCalls,
					test.wantProductionCalls,
				)
			}
			if fallbackCalls != test.wantFallbackCalls {
				t.Fatalf(
					"fallback resolver calls = %d, want %d",
					fallbackCalls,
					test.wantFallbackCalls,
				)
			}
			if test.wantID != "" && len(createdIDs) > 0 &&
				createdIDs[0] != test.wantID {
				t.Fatalf(
					"application ID = %q, want %q",
					createdIDs[0],
					test.wantID,
				)
			}
			if err == nil && test.wantID == qaApplicationID {
				if options.DataDirectory != qaDirectory {
					t.Fatalf(
						"QA data directory = %q, want %q",
						options.DataDirectory,
						qaDirectory,
					)
				}
				if options.ExitAfter != 3*time.Second {
					t.Fatalf(
						"QA exit duration = %s, want 3s",
						options.ExitAfter,
					)
				}
			}
		})
	}
}

func TestActualProductionRootsAreRejected(t *testing.T) {
	fyneRoot, err := productionDataDirectory()
	if err != nil {
		t.Fatalf("productionDataDirectory: %v", err)
	}
	fallbackRoot, err := fallbackDataDirectory()
	if err != nil {
		t.Fatalf("fallbackDataDirectory: %v", err)
	}

	tests := []struct {
		name      string
		directory string
		wantError string
	}{
		{
			name:      "Fyne storage",
			directory: fyneRoot,
			wantError: "Fyne production storage root",
		},
		{
			name:      "fallback storage",
			directory: fallbackRoot,
			wantError: "fallback production storage root",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateQAIsolation(
				test.directory,
				productionDataDirectory,
				fallbackDataDirectory,
			)
			if err == nil ||
				!strings.Contains(err.Error(), test.wantError) {
				t.Fatalf(
					"error = %v, want containing %q",
					err,
					test.wantError,
				)
			}
		})
	}
}
