package buildinfo

import (
	"strings"
	"testing"
)

// TestAccessorsNeverReturnEmpty guards the property the UI relies on: an about
// box must never render a blank version or commit, whether the binary was
// produced by a packaging script or by a bare `go build`.
func TestAccessorsNeverReturnEmpty(t *testing.T) {
	accessors := map[string]func() string{
		"Version":   Version,
		"Commit":    Commit,
		"BuildDate": BuildDate,
		"Summary":   Summary,
	}
	for name, accessor := range accessors {
		if value := accessor(); strings.TrimSpace(value) == "" {
			t.Errorf("%s() returned an empty string", name)
		}
	}
}

// TestInjectedValuesWin confirms the link-time values take precedence over the
// development fallbacks, which is what the packaging scripts depend on.
func TestInjectedValuesWin(t *testing.T) {
	originalVersion, originalCommit, originalDate := version, commit, buildDate
	t.Cleanup(func() {
		version, commit, buildDate = originalVersion, originalCommit, originalDate
	})

	version, commit, buildDate = "1.2.3", "abcdef123456", "2026-07-26T00:00:00Z"

	if got := Version(); got != "1.2.3" {
		t.Errorf("Version() = %q, want the injected value", got)
	}
	if got := Commit(); got != "abcdef123456" {
		t.Errorf("Commit() = %q, want the injected value", got)
	}
	if got := BuildDate(); got != "2026-07-26T00:00:00Z" {
		t.Errorf("BuildDate() = %q, want the injected value", got)
	}
	if got := Summary(); !strings.Contains(got, "1.2.3") ||
		!strings.Contains(got, "abcdef123456") {
		t.Errorf("Summary() = %q, want version and commit", got)
	}
}

// TestDevelopmentFallback confirms an unstamped build reports a placeholder
// version rather than an empty one.
func TestDevelopmentFallback(t *testing.T) {
	original := version
	t.Cleanup(func() { version = original })

	version = ""
	if got := Version(); got != developmentVersion {
		t.Errorf("Version() = %q, want %q", got, developmentVersion)
	}
}
