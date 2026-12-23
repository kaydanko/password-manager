// Package bootstrap is the desktop composition root. It is the only GUI-side
// package that connects Fyne, ciphertext storage, and application services.
package bootstrap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"

	"passwordmanager/internal/application"
	"passwordmanager/internal/entropy"
	"passwordmanager/internal/generator"
	"passwordmanager/internal/platform/acousticalert"
	"passwordmanager/internal/platform/autolock"
	"passwordmanager/internal/platform/biometrics"
	platformclipboard "passwordmanager/internal/platform/clipboard"
	"passwordmanager/internal/platform/sysentropy"
	"passwordmanager/internal/storage"
	"passwordmanager/internal/ui"
)

const (
	applicationID   = "com.syntrope.passwordmanager"
	qaApplicationID = "com.syntrope.passwordmanager.qa"

	// QADataDirectoryEnv isolates native smoke tests from production data.
	// Its value must be an absolute path.
	QADataDirectoryEnv = "PASSWORD_MANAGER_QA_DATA_DIR"
	// QAExitAfterEnv requests a clean automatic exit for native smoke tests.
	QAExitAfterEnv = "PASSWORD_MANAGER_QA_EXIT_AFTER"
)

// LifecycleHooks are the exact callbacks wired to Fyne. Tests can invoke the
// same functions without depending on a concrete Fyne lifecycle type.
type LifecycleHooks struct {
	Started           func()
	EnteredForeground func()
	ExitedForeground  func()
	Stopped           func()
}

// Options injects desktop composition dependencies for headless tests.
type Options struct {
	App                fyne.App
	DataDirectory      string
	Service            application.Service
	StoreCloser        io.Closer
	Clipboard          platformclipboard.SecretClipboard
	Biometrics         biometrics.KeyStore
	Generator          generator.PasswordGenerator
	DuressAlertEmitter ui.DuressAlertEmitter
	DeviceMode         *ui.DeviceMode
	FirstRun           *bool
	SkipRun            bool
	ExitAfter          time.Duration
	OnReady            func(*ui.Application, LifecycleHooks)
}

type launchConfiguration struct {
	applicationID string
	dataDirectory string
	exitAfter     time.Duration
	qa            bool
}

// Run composes and runs the desktop application. QA environment overrides are
// resolved atomically before a Fyne application or vault store is created.
func Run() error {
	options, err := optionsFromEnvironment(
		os.Getenv,
		app.NewWithID,
		productionDataDirectory,
		fallbackDataDirectory,
	)
	if err != nil {
		return err
	}
	return RunWithOptions(options)
}

func optionsFromEnvironment(
	getenv func(string) string,
	newApplication func(string) fyne.App,
	productionRoot func() (string, error),
	fallbackRoot func() (string, error),
) (Options, error) {
	configuration, err := resolveLaunchConfiguration(
		getenv(QADataDirectoryEnv),
		getenv(QAExitAfterEnv),
	)
	if err != nil {
		return Options{}, err
	}

	if configuration.qa {
		if err := validateQAIsolation(
			configuration.dataDirectory,
			productionRoot,
			fallbackRoot,
		); err != nil {
			return Options{}, err
		}
	}

	desktopApp := newApplication(configuration.applicationID)
	return Options{
		App:           desktopApp,
		DataDirectory: configuration.dataDirectory,
		ExitAfter:     configuration.exitAfter,
	}, nil
}

func validateQAIsolation(
	qaDirectory string,
	productionRoot func() (string, error),
	fallbackRoot func() (string, error),
) error {
	if productionRoot == nil {
		return fmt.Errorf(
			"determine production storage root: resolver unavailable",
		)
	}
	root, err := productionRoot()
	if err != nil {
		return fmt.Errorf(
			"determine production storage root: %w",
			err,
		)
	}
	if root == "" || !filepath.IsAbs(root) {
		return fmt.Errorf(
			"determine production storage root: resolver returned an invalid path",
		)
	}
	if sameDirectory(qaDirectory, root) {
		return fmt.Errorf(
			"%s must not point to the Fyne production storage root",
			QADataDirectoryEnv,
		)
	}

	if fallbackRoot == nil {
		return fmt.Errorf(
			"determine fallback production storage root: resolver unavailable",
		)
	}
	fallback, err := fallbackRoot()
	if err != nil {
		return fmt.Errorf(
			"determine fallback production storage root: %w",
			err,
		)
	}
	if fallback == "" || !filepath.IsAbs(fallback) {
		return fmt.Errorf(
			"determine fallback production storage root: resolver returned an invalid path",
		)
	}
	if sameDirectory(qaDirectory, fallback) {
		return fmt.Errorf(
			"%s must not point to the fallback production storage root",
			QADataDirectoryEnv,
		)
	}
	return nil
}

func resolveLaunchConfiguration(
	dataDirectoryValue string,
	exitAfterValue string,
) (launchConfiguration, error) {
	hasDataDirectory := dataDirectoryValue != ""
	hasExitAfter := exitAfterValue != ""
	if hasDataDirectory != hasExitAfter {
		return launchConfiguration{}, fmt.Errorf(
			"%s and %s must be set together for isolated QA mode",
			QADataDirectoryEnv,
			QAExitAfterEnv,
		)
	}
	if !hasDataDirectory {
		return launchConfiguration{
			applicationID: applicationID,
		}, nil
	}
	if !filepath.IsAbs(dataDirectoryValue) {
		return launchConfiguration{}, fmt.Errorf(
			"%s must be an absolute path",
			QADataDirectoryEnv,
		)
	}
	exitAfter, err := time.ParseDuration(exitAfterValue)
	if err != nil || exitAfter <= 0 {
		return launchConfiguration{}, fmt.Errorf(
			"%s must be a positive duration",
			QAExitAfterEnv,
		)
	}
	return launchConfiguration{
		applicationID: qaApplicationID,
		dataDirectory: filepath.Clean(dataDirectoryValue),
		exitAfter:     exitAfter,
		qa:            true,
	}, nil
}

// productionDataDirectory mirrors Fyne v2.8's desktop storage-root selection
// without constructing a production-identity Fyne app during QA startup.
func productionDataDirectory() (string, error) {
	var root string
	switch runtime.GOOS {
	case "darwin":
		homeDirectory, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(
			homeDirectory,
			"Library",
			"Preferences",
			"fyne",
		)
	case "windows":
		homeDirectory, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(
			homeDirectory,
			"AppData",
			"Roaming",
			"fyne",
		)
	default:
		configDirectory, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(configDirectory, "fyne")
	}
	if root == "" || !filepath.IsAbs(root) {
		return "", fmt.Errorf("fyne configuration root is unavailable")
	}
	return filepath.Join(root, applicationID), nil
}

func fallbackDataDirectory() (string, error) {
	configDirectory, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	if configDirectory == "" || !filepath.IsAbs(configDirectory) {
		return "", fmt.Errorf("user configuration root is unavailable")
	}
	return filepath.Join(configDirectory, "PasswordManager"), nil
}

func sameDirectory(first, second string) bool {
	if filepath.Clean(first) == filepath.Clean(second) {
		return true
	}
	firstInfo, firstErr := os.Stat(first)
	secondInfo, secondErr := os.Stat(second)
	return firstErr == nil && secondErr == nil &&
		os.SameFile(firstInfo, secondInfo)
}

// RunWithOptions composes the app with injectable dependencies. Production
// behavior is unchanged when options is the zero value.
func RunWithOptions(options Options) error {
	desktopApp := options.App
	if desktopApp == nil {
		desktopApp = app.NewWithID(applicationID)
	}
	desktopApp.Settings().SetTheme(ui.NewAtelierTheme())

	vaultDirectory, err := resolveDataDirectory(
		desktopApp,
		options.DataDirectory,
	)
	if err != nil {
		return fmt.Errorf("locate private app data: %w", err)
	}

	vaultService := options.Service
	closer := options.StoreCloser
	if vaultService == nil {
		store, storeErr := storage.NewFileStore(vaultDirectory)
		if storeErr != nil {
			return fmt.Errorf("open private vault storage: %w", storeErr)
		}
		vaultService = application.NewVaultService(store)
		closer = store
	}

	firstRun, err := resolveFirstRun(
		vaultDirectory,
		options.FirstRun,
	)
	if err != nil {
		if closer != nil {
			_ = closer.Close()
		}
		return fmt.Errorf("inspect encrypted vault: %w", err)
	}

	passwordGenerator := options.Generator
	var entropyCollector *entropy.Collector
	if passwordGenerator == nil {
		passwordGenerator, entropyCollector = newEntropyBackedGenerator()
	}
	// Stop is safe on a nil collector and when called more than once.
	defer entropyCollector.Stop()
	controller := ui.NewController(vaultService, passwordGenerator)
	// Biometric unlock is opt-in and per-vault. The vault identity is the
	// application ID, so a QA launch can never reach the production keychain
	// item and vice versa.
	biometricStore := options.Biometrics
	if biometricStore == nil {
		biometricStore = newPlatformBiometrics()
	}
	controller.SetBiometrics(biometricStore, configuredApplicationID(options))
	secretClipboard := options.Clipboard
	if secretClipboard == nil {
		secretClipboard = newFyneClipboard(desktopApp.Clipboard())
	}

	var shell *ui.Application
	idleLock := autolock.New(
		ui.PreferredAutoLock(desktopApp.Preferences()),
		func() {
			fyne.Do(func() {
				if shell != nil {
					shell.LockForSecurity(
						"Vault locked after inactivity.",
					)
				}
			})
		},
	)
	deviceMode := ui.CurrentDeviceMode()
	if options.DeviceMode != nil {
		deviceMode = *options.DeviceMode
	}
	shell = ui.NewApplicationWithDeviceMode(
		desktopApp,
		controller,
		secretClipboard,
		idleLock,
		firstRun,
		vaultDirectory,
		deviceMode,
	)
	duressAlertEmitter := options.DuressAlertEmitter
	if duressAlertEmitter == nil {
		duressAlertEmitter = acousticalert.NewOtoEmitter()
	}
	shell.SetDuressAlertEmitter(duressAlertEmitter)
	if entropyCollector != nil {
		shell.SetInteractionEntropy(entropyCollector)
		// Polling starts in the background; nothing here waits for a sensor.
		entropyCollector.Start()
	}

	var (
		closeStoreOnce sync.Once
		cleanupErr     error
	)
	closeStore := func() {
		closeStoreOnce.Do(func() {
			if closer != nil {
				cleanupErr = closer.Close()
			}
		})
	}
	hooks := LifecycleHooks{
		Started: shell.RestoreScreenGuard,
		Stopped: func() {
			// The native driver is already gone when Fyne delivers this
			// callback. Only driver-independent shell cleanup is safe here.
			shell.ShutdownAfterDriver()
			closeStore()
		},
	}
	if deviceMode.Mobile {
		// Mobile foreground/background callbacks represent an Activity leaving
		// the screen, not a user briefly focusing another desktop window. Lock
		// and wipe immediately; backgrounding is never an alert-emission path.
		hooks.EnteredForeground = func() {
			shell.EnterMobileForeground(
				"Vault remains locked after returning to the app.",
			)
		}
		hooks.ExitedForeground = func() {
			shell.ExitMobileForeground(
				"Vault locked while the app was not in use.",
			)
		}
	} else {
		// Fyne reports desktop window focus changes through these lifecycle
		// callbacks, so retain the focus-aware grace-period handlers.
		hooks.EnteredForeground = func() {
			shell.WindowFocused(
				"Vault remains locked after returning to the app.",
			)
		}
		hooks.ExitedForeground = func() {
			shell.WindowUnfocused(
				"Vault locked while the app was not in use.",
			)
		}
	}
	desktopApp.Lifecycle().SetOnStarted(hooks.Started)
	desktopApp.Lifecycle().SetOnEnteredForeground(
		hooks.EnteredForeground,
	)
	desktopApp.Lifecycle().SetOnExitedForeground(
		hooks.ExitedForeground,
	)
	desktopApp.Lifecycle().SetOnStopped(hooks.Stopped)

	shell.Show()
	if options.OnReady != nil {
		options.OnReady(shell, hooks)
	}
	if options.SkipRun {
		shell.Shutdown()
		closeStore()
		return cleanupErr
	}

	var exitTimer *time.Timer
	if options.ExitAfter > 0 {
		exitTimer = time.AfterFunc(options.ExitAfter, func() {
			fyne.Do(func() {
				// Clear secrets and the native clipboard before Quit tears
				// down the graphics driver.
				shell.Shutdown()
				desktopApp.Quit()
			})
		})
	}
	desktopApp.Run()
	if exitTimer != nil {
		exitTimer.Stop()
	}
	shell.ShutdownAfterDriver()
	closeStore()
	if cleanupErr != nil {
		return fmt.Errorf(
			"close private vault storage: %w",
			cleanupErr,
		)
	}
	return nil
}

// newEntropyBackedGenerator composes the production password generator: an
// entropy pool seeded from the system CSPRNG, plus a background collector
// that mixes in timing jitter, runtime state, and whatever telemetry this
// device offers. If the pool cannot be seeded the generator reads the system
// CSPRNG directly, which is the behavior before ADR-0023.
func newEntropyBackedGenerator() (
	generator.PasswordGenerator,
	*entropy.Collector,
) {
	pool, err := entropy.NewPool()
	if err != nil {
		return generator.NewGenerator(), nil
	}

	sources := []entropy.Source{
		entropy.Once(entropy.EnvironmentSource{}),
		entropy.JitterSource{},
		entropy.RuntimeSource{},
	}
	for _, source := range sysentropy.Sources() {
		sources = append(sources, source)
	}
	return generator.NewSeededGenerator(pool),
		entropy.NewCollector(pool, entropy.DefaultInterval, sources...)
}

func resolveDataDirectory(
	desktopApp fyne.App,
	explicit string,
) (string, error) {
	if explicit != "" {
		if !filepath.IsAbs(explicit) {
			return "", fmt.Errorf(
				"QA data directory must be absolute",
			)
		}
		if err := os.MkdirAll(explicit, 0o700); err != nil {
			return "", err
		}
		return filepath.Clean(explicit), nil
	}
	return dataDirectory(desktopApp)
}

func dataDirectory(desktopApp fyne.App) (string, error) {
	if desktopApp != nil && desktopApp.Storage() != nil {
		root := desktopApp.Storage().RootURI()
		if root != nil && root.Scheme() == "file" &&
			root.Path() != "" {
			return root.Path(), nil
		}
	}
	return fallbackDataDirectory()
}

func resolveFirstRun(
	vaultDirectory string,
	explicit *bool,
) (bool, error) {
	if explicit != nil {
		return *explicit, nil
	}
	return vaultIsMissing(vaultDirectory)
}

func vaultIsMissing(vaultDirectory string) (bool, error) {
	_, err := os.Lstat(filepath.Join(
		vaultDirectory,
		ui.VaultFilename,
	))
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, os.ErrNotExist):
		return true, nil
	default:
		return false, err
	}
}

// newFyneClipboard binds the toolkit-independent clipboard adapter to Fyne's
// application clipboard and threading model.
//
// This wiring lives in the composition root on purpose. fyne.Clipboard
// structurally satisfies platformclipboard.Backend, so the adapter itself
// never imports the UI toolkit and stays reusable behind another interface.
// tests/architecture_test.go enforces that boundary.
func newFyneClipboard(
	backend fyne.Clipboard,
) *platformclipboard.Adapter {
	return platformclipboard.NewAdapter(
		backend,
		func(
			delay time.Duration,
			callback func(),
		) platformclipboard.Timer {
			return time.AfterFunc(delay, callback)
		},
		fyne.Do,
	)
}

// configuredApplicationID reports the identity under which biometric keys are
// stored. Tests and QA launches supply their own Fyne app, whose UniqueID
// carries the QA application ID, which keeps their keychain entries separate
// from production.
func configuredApplicationID(options Options) string {
	if options.App != nil {
		if id := options.App.UniqueID(); id != "" {
			return id
		}
	}
	return applicationID
}
