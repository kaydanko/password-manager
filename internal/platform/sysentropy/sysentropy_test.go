package sysentropy

import (
	"runtime"
	"testing"
	"time"
)

// Whatever this machine offers, asking for telemetry must never fail,
// panic, or stall.
func TestSourcesAreSafeOnThisPlatform(t *testing.T) {
	t.Parallel()

	sources := Sources()
	switch runtime.GOOS {
	case "darwin", "linux", "windows":
		if len(sources) == 0 {
			t.Logf("no telemetry provider is available in this environment")
		}
	}

	names := make(map[string]struct{}, len(sources))
	for _, source := range sources {
		name := source.Name()
		if name == "" {
			t.Errorf("%T has no name", source)
		}
		if _, duplicate := names[name]; duplicate {
			t.Errorf("duplicate source name %q", name)
		}
		names[name] = struct{}{}

		started := time.Now()
		sample := source.Sample([]byte{0xaa})
		if elapsed := time.Since(started); elapsed > 2*time.Second {
			t.Errorf("%s took %v to sample", name, elapsed)
		}
		// A provider is only listed after it produced data once.
		if len(sample) <= 1 {
			t.Errorf("%s is listed but returned no readings", name)
		}
		if sample[0] != 0xaa {
			t.Errorf("%s did not append to the given slice", name)
		}
	}
}
