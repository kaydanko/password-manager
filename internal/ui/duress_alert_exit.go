package ui

import (
	"context"
	"time"

	appservice "passwordmanager/internal/application"
)

const defaultDuressAlertTimeout = 3 * time.Second

// DuressAlertEmitter synchronously consumes only opaque encrypted PMA1
// records. Production supplies the acoustic platform adapter; tests can
// inject a deterministic recorder.
type DuressAlertEmitter interface {
	Emit(context.Context, ...[]byte) error
}

// SetDuressAlertEmitter installs the best-effort exit emitter. Constructing
// the production emitter is lazy and does not initialize an audio device.
func (application *Application) SetDuressAlertEmitter(
	emitter DuressAlertEmitter,
) {
	application.duressAlert = emitter
}

// prepareDuressAlert is the only UI path that reads pairing configuration and
// asks the controller to create encrypted records. Every caller invokes it
// before locking, because locking deliberately clears the duress-session bit.
func (application *Application) prepareDuressAlert() appservice.DuressAlertRecords {
	if application == nil || application.controller == nil ||
		!application.controller.IsDuressSession() {
		return nil
	}
	config, ok := application.DuressAcousticAlertConfig()
	if !ok {
		return nil
	}
	defer config.wipe()
	records, err := application.controller.PrepareDuressAlert(
		config.ListenerPublicKey[:],
		config.PairingSecret[:],
		config.DeviceID[:],
	)
	if err != nil || len(records) != 2 {
		wipeDuressAlertRecords(records)
		return nil
	}
	return records
}

// ExitMobileForeground prepares only opaque encrypted records before the
// ordinary background lock clears the duress-session bit. It does not emit:
// Android Home/app-switch is a reversible lifecycle transition, not evidence
// that the app has exited.
func (application *Application) ExitMobileForeground(reason string) {
	if application == nil {
		return
	}
	application.cachePendingMobileDuressAlert(
		application.prepareDuressAlert(),
	)
	application.ExitForeground(reason)
}

// EnterMobileForeground cancels the pending exit alert. Returning to the app
// proves the background transition was ordinary; the vault remains locked and
// only the authentication screen is restored.
func (application *Application) EnterMobileForeground(reason string) {
	if application == nil {
		return
	}
	application.discardPendingMobileDuressAlert()
	application.EnterForeground(reason)
	application.promptForBiometricsOnReturn()
}

func (application *Application) takePendingMobileDuressAlert() appservice.DuressAlertRecords {
	application.stateMu.Lock()
	records := application.pendingMobileDuressAlert
	application.pendingMobileDuressAlert = nil
	application.stateMu.Unlock()
	return records
}

func (application *Application) cachePendingMobileDuressAlert(
	records appservice.DuressAlertRecords,
) {
	if len(records) != 2 {
		wipeDuressAlertRecords(records)
		return
	}

	application.stateMu.Lock()
	replaced := application.pendingMobileDuressAlert
	if len(replaced) == 2 {
		// Duplicate mobile exit callbacks are normal. The first valid records
		// were prepared while the duress session was still available, so they
		// always win over later callbacks after the background lock.
		application.stateMu.Unlock()
		wipeDuressAlertRecords(records)
		return
	}
	application.pendingMobileDuressAlert = records
	application.stateMu.Unlock()
	wipeDuressAlertRecords(replaced)
}

func (application *Application) discardPendingMobileDuressAlert() {
	wipeDuressAlertRecords(application.takePendingMobileDuressAlert())
}

func wipeDuressAlertRecords(
	records appservice.DuressAlertRecords,
) {
	for index := range records {
		clear(records[index])
		records[index] = nil
	}
	clear(records)
}

// emitDuressAlert is deliberately synchronous: shutdown must not leave an
// untracked player goroutine behind after the driver or store is torn down.
// All failures are silent best effort in the coerced session.
func (application *Application) emitDuressAlert(
	records appservice.DuressAlertRecords,
) {
	defer wipeDuressAlertRecords(records)
	if application == nil || application.duressAlert == nil || len(records) != 2 {
		return
	}
	timeout := application.duressAlertTimeout
	if timeout <= 0 {
		timeout = defaultDuressAlertTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = application.duressAlert.Emit(ctx, records...)
}
