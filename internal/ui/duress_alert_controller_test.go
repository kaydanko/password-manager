package ui

import (
	"bytes"
	"errors"
	"testing"

	"passwordmanager/internal/application"
)

func TestControllerForwardsOpaqueDuressAlertPreparation(t *testing.T) {
	t.Parallel()
	wantErr := errors.New("preparation failed")
	wantRecords := application.DuressAlertRecords{
		[]byte("opaque compromise"),
		[]byte("opaque SOS"),
	}
	service := &fakeService{
		duressAlertRecords: wantRecords,
		duressAlertErr:     wantErr,
	}
	controller := NewController(service, &fakeGenerator{})
	publicKey := bytes.Repeat([]byte{0x42}, 32)
	secret := bytes.Repeat([]byte{0x33}, 32)
	deviceID := bytes.Repeat([]byte{0x24}, 16)

	records, err := controller.PrepareDuressAlert(publicKey, secret, deviceID)
	if !errors.Is(err, wantErr) {
		t.Fatalf("PrepareDuressAlert error = %v, want %v", err, wantErr)
	}
	if !bytes.Equal(records[0], wantRecords[0]) ||
		!bytes.Equal(records[1], wantRecords[1]) {
		t.Fatal("controller changed opaque records")
	}
	if !bytes.Equal(service.duressAlertKey, publicKey) ||
		!bytes.Equal(service.duressAlertSecret, secret) ||
		!bytes.Equal(service.duressAlertDevice, deviceID) {
		t.Fatal("controller did not forward recipient key, secret and device ID")
	}
}
