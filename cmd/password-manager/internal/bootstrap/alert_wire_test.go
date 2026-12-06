package bootstrap

import (
	"testing"

	"passwordmanager/internal/application"
	"passwordmanager/internal/platform/acousticalert"
)

// The application layer seals alert records and the acoustic layer frames
// them, and the architecture keeps the two from importing each other. This is
// the one place that sees both, so it pins that they agree on the record size.
func TestAlertRecordSizeAgreesAcrossLayers(t *testing.T) {
	if application.DuressAlertMaxRecordLength != acousticalert.RecordLength {
		t.Fatalf(
			"application seals %d-byte records; acousticalert frames %d-byte records",
			application.DuressAlertMaxRecordLength,
			acousticalert.RecordLength,
		)
	}
}
