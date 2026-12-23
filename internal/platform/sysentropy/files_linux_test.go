package sysentropy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFileSourceSkipsUnreadableFiles(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	present := filepath.Join(directory, "temp")
	if err := os.WriteFile(present, []byte("41234\n"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	empty := filepath.Join(directory, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	missing := filepath.Join(directory, "missing")

	if source := newFileSource("none", []string{missing, empty, directory}); source != nil {
		t.Fatalf("source without readable files = %v, want nil", source.paths)
	}

	source := newFileSource("some", []string{missing, present, empty})
	if source == nil {
		t.Fatal("source with one readable file is nil")
	}
	if got := source.Sample(nil); !bytes.Equal(got, []byte("41234\n")) {
		t.Fatalf("Sample() = %q, want the raw file contents", got)
	}

	// A sensor that disappears after startup yields nothing, not an error.
	if err := os.Remove(present); err != nil {
		t.Fatalf("remove fixture: %v", err)
	}
	if got := source.Sample([]byte{1}); !bytes.Equal(got, []byte{1}) {
		t.Fatalf("Sample() after removal = %q, want dst unchanged", got)
	}
}

func TestFileSourceBoundsEachRead(t *testing.T) {
	t.Parallel()

	large := filepath.Join(t.TempDir(), "large")
	if err := os.WriteFile(large, make([]byte, maxFileBytes*3), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	source := newFileSource("large", []string{large})
	if source == nil {
		t.Fatal("source is nil")
	}
	if got := len(source.Sample(nil)); got != maxFileBytes {
		t.Fatalf("Sample() read %d bytes, want the %d-byte bound", got, maxFileBytes)
	}
}

func TestDiscoverBoundsMatches(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	for index := range maxDiscoveredFiles + 8 {
		name := filepath.Join(directory, "zone"+string(rune('a'+index)))
		if err := os.WriteFile(name, []byte("1"), 0o600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
	}
	found := discover(filepath.Join(directory, "zone*"), "[")
	if len(found) != maxDiscoveredFiles {
		t.Fatalf("discover() returned %d paths, want %d", len(found), maxDiscoveredFiles)
	}
}
