// Package sysentropy reads operating-system and hardware telemetry that
// varies from moment to moment: memory and scheduler statistics,
// temperatures, battery state, and motion sensors.
//
// The readings supplement the system random number generator; they never
// replace it. Every provider is optional. One that the current platform,
// device, or sandbox does not offer is left out of Sources, and one that
// stops working later simply returns nothing. No provider needs elevated
// privileges or a runtime permission prompt.
package sysentropy

// Source is one telemetry provider. Sample appends raw readings to dst and
// returns the extended slice, or dst unchanged when nothing can be read.
// The method set matches the entropy pool's source interface, so the
// composition root can pass these providers on without an adapter.
type Source interface {
	Name() string
	Sample(dst []byte) []byte
}

// Sources returns the providers that work on this device right now. The
// result may be empty.
func Sources() []Source {
	return platformSources()
}
