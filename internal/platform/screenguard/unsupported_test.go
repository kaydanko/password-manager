package screenguard

import (
	"errors"
	"testing"
)

func TestUnsupportedGuardNeverClaimsCaptureProtection(t *testing.T) {
	guard := Unsupported{}
	if guard.Available() {
		t.Fatal("unsupported guard advertised screen-capture protection")
	}
	if err := guard.Protect(1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Protect error = %v, want ErrUnavailable", err)
	}
	if guard.Protected(1) {
		t.Fatal("unsupported guard claimed the window was protected")
	}
	if err := guard.Unprotect(1); err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
}
