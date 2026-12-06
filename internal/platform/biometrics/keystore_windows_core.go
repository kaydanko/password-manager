package biometrics

const windowsHelloCredentialPrefix = "PasswordManager/WindowsHello/"

// windowsHelloBackend isolates the Windows ABI from the security-critical
// ordering that can be tested on every development platform.
type windowsHelloBackend interface {
	Available() bool
	CredentialExists(target string) bool
	StoreCredential(target string, key []byte) error
	Verify(reason string) error
	LoadCredential(target string) ([]byte, error)
	DeleteCredential(target string) error
}

// windowsHelloKeyStore keeps the derived vault key in Windows Credential
// Manager and requires Windows Hello verification before asking the operating
// system to return it.
//
// This is intentionally TierApplicationEnforced: Windows protects the
// credential for the signed-in user, while this process is responsible for
// performing the Hello check before CredReadW. It must never be described as
// hardware-enforced.
type windowsHelloKeyStore struct {
	backend windowsHelloBackend
}

func (store windowsHelloKeyStore) Available() bool {
	return store.backend != nil && store.backend.Available()
}

func (store windowsHelloKeyStore) HardwarePresent() bool {
	return store.Available()
}

func (store windowsHelloKeyStore) Tier() Tier {
	if !store.Available() {
		return TierNone
	}
	return TierApplicationEnforced
}

func (store windowsHelloKeyStore) Enrolled(vaultID string) bool {
	return store.Available() &&
		store.backend.CredentialExists(windowsHelloTarget(vaultID))
}

func (store windowsHelloKeyStore) Enroll(vaultID string, key []byte) error {
	if !store.Available() {
		return ErrUnavailable
	}
	if len(key) == 0 {
		return ErrAuthenticationFailed
	}
	return store.backend.StoreCredential(windowsHelloTarget(vaultID), key)
}

func (store windowsHelloKeyStore) Unlock(
	vaultID string,
	reason string,
) ([]byte, error) {
	if !store.Available() {
		return nil, ErrUnavailable
	}
	target := windowsHelloTarget(vaultID)
	if !store.backend.CredentialExists(target) {
		return nil, ErrNotEnrolled
	}

	// This ordering is the security boundary for the application-enforced
	// tier. Never move LoadCredential before Verify.
	if err := store.backend.Verify(reason); err != nil {
		return nil, err
	}
	return store.backend.LoadCredential(target)
}

func (store windowsHelloKeyStore) Unenroll(vaultID string) error {
	if store.backend == nil {
		return nil
	}
	// Deletion does not require Hello availability. A user must still be able
	// to remove a saved key after sensors are disabled or system policy
	// changes.
	return store.backend.DeleteCredential(windowsHelloTarget(vaultID))
}

func windowsHelloTarget(vaultID string) string {
	return windowsHelloCredentialPrefix + vaultID
}

var _ KeyStore = windowsHelloKeyStore{}
