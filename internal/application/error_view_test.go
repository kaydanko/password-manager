package application

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"passwordmanager/internal/cryptography"
	"passwordmanager/internal/storage"
)

func TestDescribeErrorReturnsStableSafeMessages(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		severity ErrorSeverity
	}{
		{
			name: "authentication",
			err: fmt.Errorf(
				"open secret-account: %w",
				cryptography.ErrAuthentication,
			),
		},
		{
			name: "concurrent modification",
			err:  storage.ErrConcurrentModification,
		},
		{
			name:     "durability warning",
			err:      storage.ErrDurabilityUncertain,
			severity: ErrorSeverityWarning,
		},
		{
			name: "unsaved changes",
			err:  ErrUnsavedChanges,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			view := DescribeError(test.err)
			if view.Message == "" {
				t.Fatal("empty presentation message")
			}
			if view.Severity != test.severity {
				t.Fatalf(
					"severity = %v, want %v",
					view.Severity,
					test.severity,
				)
			}
			if strings.Contains(view.Message, "secret-account") {
				t.Fatalf(
					"presentation leaked operation detail: %q",
					view.Message,
				)
			}
		})
	}
}

func TestDescribeErrorUnknownDoesNotExposeCause(t *testing.T) {
	cause := errors.New("sensitive internal path")
	view := DescribeError(cause)
	if strings.Contains(view.Message, cause.Error()) {
		t.Fatalf("unknown error leaked cause: %q", view.Message)
	}
}
