//go:build !linux && !darwin && !windows

package sysentropy

// platformSources reports no telemetry on platforms without a provider. The
// entropy pool keeps working from the system generator and the universal
// sources alone.
func platformSources() []Source { return nil }
