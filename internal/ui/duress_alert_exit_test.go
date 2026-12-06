package ui

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	fynetest "fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"passwordmanager/internal/application"
	"passwordmanager/internal/domain"
	"passwordmanager/internal/platform/autolock"
)

type exitAlertEmitter struct {
	mu      sync.Mutex
	calls   int
	records [][]byte
	emit    func(context.Context, ...[]byte) error
}

func (emitter *exitAlertEmitter) Emit(
	ctx context.Context,
	records ...[]byte,
) error {
	emitter.mu.Lock()
	emitter.calls++
	emitter.records = make([][]byte, len(records))
	for index := range records {
		emitter.records[index] = append([]byte(nil), records[index]...)
	}
	emitter.mu.Unlock()
	if emitter.emit != nil {
		return emitter.emit(ctx, records...)
	}
	return nil
}

func (emitter *exitAlertEmitter) callCount() int {
	emitter.mu.Lock()
	defer emitter.mu.Unlock()
	return emitter.calls
}

type exitAlertClipboard struct {
	mu      sync.Mutex
	content string
	cleared bool
	closed  bool
}

func (clipboard *exitAlertClipboard) WriteSecret(
	value string,
	_ time.Duration,
) {
	clipboard.mu.Lock()
	defer clipboard.mu.Unlock()
	clipboard.content = value
	clipboard.cleared = false
}

func (clipboard *exitAlertClipboard) Clear() {
	clipboard.mu.Lock()
	defer clipboard.mu.Unlock()
	clipboard.content = ""
	clipboard.cleared = true
}

func (clipboard *exitAlertClipboard) Close() {
	clipboard.mu.Lock()
	defer clipboard.mu.Unlock()
	clipboard.content = ""
	clipboard.cleared = true
	clipboard.closed = true
}

func (clipboard *exitAlertClipboard) state() (string, bool, bool) {
	clipboard.mu.Lock()
	defer clipboard.mu.Unlock()
	return clipboard.content, clipboard.cleared, clipboard.closed
}

func newDuressExitShell(t *testing.T, dirty bool) (
	*Application,
	*fakeService,
	*exitAlertClipboard,
	func(),
) {
	t.Helper()
	fyneApp := fynetest.NewApp()
	fyneApp.Settings().SetTheme(NewAtelierTheme())
	service := &fakeService{
		dirty: dirty,
		credentials: []domain.Credential{{
			ID:       "one",
			Title:    "Private account",
			Username: "owner@example.com",
			Password: "secret-password",
		}},
		duressAlertRecords: application.DuressAlertRecords{
			[]byte("opaque-COMPROMISE"),
			[]byte("opaque-SOS"),
		},
	}
	clipboard := &exitAlertClipboard{}
	shell := NewApplication(
		fyneApp,
		NewController(service, &fakeGenerator{}),
		clipboard,
		autolock.New(0, nil),
		false,
		t.TempDir(),
	)
	pairAlertFixture(t, shell, 0xa5)
	service.duressSession = true
	shell.unlocked = true
	shell.showMain()
	clipboard.WriteSecret("clipboard-secret", time.Minute)
	cleanup := func() {
		service.duressSession = false
		shell.SetDuressAlertEmitter(nil)
		shell.Shutdown()
		fyneApp.Quit()
	}
	return shell, service, clipboard, cleanup
}

func tapExitDialogButton(t *testing.T, shell *Application, text string) {
	t.Helper()
	overlay := shell.window.Canvas().Overlays().Top()
	if overlay == nil {
		t.Fatal("expected confirmation overlay")
	}
	var button *widget.Button
	walkObjects(overlay, func(object fyne.CanvasObject) {
		candidate, ok := object.(*widget.Button)
		if ok && candidate.Text == text {
			button = candidate
		}
	})
	if button == nil {
		t.Fatalf("confirmation button %q was not found", text)
	}
	fynetest.Tap(button)
}

func assertAlertBuffersZero(t *testing.T, records ...[]byte) {
	t.Helper()
	for index, record := range records {
		for offset, value := range record {
			if value != 0 {
				t.Fatalf(
					"prepared record %d retained byte %#x at %d",
					index,
					value,
					offset,
				)
			}
		}
	}
}

func TestManualDuressLockPreparesBeforeLockAndEmitsAfterCleanup(
	t *testing.T,
) {
	shell, service, clipboard, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	shell.overlayMu.Lock()
	secretEntries := append([]*widget.Entry(nil), shell.screenEntries...)
	secretTexts := append([]*canvas.Text(nil), shell.screenTexts...)
	secretFlows := append([]*widget.RichText(nil), shell.screenFlows...)
	shell.overlayMu.Unlock()
	var order []string
	service.onPrepareAlert = func() { order = append(order, "prepare") }
	service.onLock = func() { order = append(order, "lock") }
	emitter := &exitAlertEmitter{emit: func(
		_ context.Context,
		records ...[]byte,
	) error {
		order = append(order, "emit")
		if service.duressSession {
			t.Error("emitter ran before the vault locked")
		}
		content, cleared, _ := clipboard.state()
		if content != "" || !cleared {
			t.Error("emitter ran before clipboard cleanup")
		}
		for _, entry := range secretEntries {
			if entry.Text != "" {
				t.Error("emitter ran before secret entries were cleared")
			}
		}
		for _, text := range secretTexts {
			if text.Text != "" {
				t.Error("emitter ran before secret canvas text was cleared")
			}
		}
		for _, flow := range secretFlows {
			if flowValue(flow) != "" {
				t.Error("emitter ran before secret flowing text was cleared")
			}
		}
		return nil
	}}
	shell.SetDuressAlertEmitter(emitter)

	shell.manualLock()

	if got := order; !equalStrings(got, []string{"prepare", "lock", "emit"}) {
		t.Fatalf("manual lock order = %v", got)
	}
	if emitter.callCount() != 1 {
		t.Fatalf("emit calls = %d, want 1", emitter.callCount())
	}
	if len(emitter.records) != 2 ||
		!bytes.Equal(emitter.records[0], []byte("opaque-COMPROMISE")) ||
		!bytes.Equal(emitter.records[1], []byte("opaque-SOS")) {
		t.Fatalf("emitted records = %q", emitter.records)
	}
}

func TestDirtyManualDuressLockCancellationEmitsZero(t *testing.T) {
	shell, service, _, cleanup := newDuressExitShell(t, true)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)
	prepareCalls := 0
	service.onPrepareAlert = func() { prepareCalls++ }

	shell.manualLock()
	tapExitDialogButton(t, shell, "Cancel")

	if prepareCalls != 0 {
		t.Fatalf("cancelled lock prepared %d alert pairs", prepareCalls)
	}
	if emitter.callCount() != 0 {
		t.Fatalf("cancelled lock emitted %d alerts", emitter.callCount())
	}
	if !service.duressSession {
		t.Fatal("cancelled lock cleared the duress session")
	}
}

func TestDirtyManualDuressLockOverlayDismissalRetainsNoAlert(t *testing.T) {
	shell, service, _, cleanup := newDuressExitShell(t, true)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)
	prepareCalls := 0
	service.onPrepareAlert = func() { prepareCalls++ }

	shell.manualLock()
	shell.dismissAllOverlays()

	if prepareCalls != 0 {
		t.Fatalf("dismissed lock prepared %d alert pairs", prepareCalls)
	}
	if emitter.callCount() != 0 {
		t.Fatalf("dismissed lock emitted %d alerts", emitter.callCount())
	}
	if !service.duressSession {
		t.Fatal("dismissed lock cleared the duress session")
	}
	if got := len(shell.window.Canvas().Overlays().List()); got != 0 {
		t.Fatalf("visible overlays after dismissal = %d", got)
	}
}

func TestManualDuressLockErrorWipesPreparedAlert(t *testing.T) {
	shell, service, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)
	first := service.duressAlertRecords[0]
	second := service.duressAlertRecords[1]
	service.lockErr = errors.New("lock unavailable")

	shell.manualLock()

	if emitter.callCount() != 0 {
		t.Fatalf("failed lock emitted %d alerts", emitter.callCount())
	}
	if !service.duressSession {
		t.Fatal("failed lock cleared the duress session")
	}
	assertAlertBuffersZero(t, first, second)
}

func TestDirtyManualDuressLockConfirmationEmitsOnce(t *testing.T) {
	shell, service, _, cleanup := newDuressExitShell(t, true)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)
	prepareCalls := 0
	forceLockCalls := 0
	var order []string
	service.onPrepareAlert = func() {
		prepareCalls++
		order = append(order, "prepare")
	}
	service.onDiscardAndLock = func() {
		forceLockCalls++
		order = append(order, "force-lock")
	}
	emitter.emit = func(context.Context, ...[]byte) error {
		order = append(order, "emit")
		if service.duressSession {
			t.Error("confirmed alert emitted before force-lock")
		}
		return nil
	}
	first := service.duressAlertRecords[0]
	second := service.duressAlertRecords[1]

	shell.manualLock()
	tapExitDialogButton(t, shell, "Discard and lock")

	if prepareCalls != 1 || forceLockCalls != 1 {
		t.Fatalf(
			"prepare/force-lock calls = %d/%d, want 1/1",
			prepareCalls,
			forceLockCalls,
		)
	}
	if emitter.callCount() != 1 {
		t.Fatalf("confirmed lock emitted %d alerts, want 1", emitter.callCount())
	}
	if got := order; !equalStrings(got, []string{"prepare", "force-lock", "emit"}) {
		t.Fatalf("confirmed lock order = %v", got)
	}
	assertAlertBuffersZero(t, first, second)
}

func TestSecurityLockPathsNeverEmitDuressAlert(t *testing.T) {
	tests := []struct {
		name string
		lock func(*Application)
	}{
		{"auto lock", func(shell *Application) {
			shell.LockForSecurity("inactivity")
		}},
		{"focus loss", func(shell *Application) {
			shell.ExitForeground("focus loss")
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			shell, _, _, cleanup := newDuressExitShell(t, false)
			defer cleanup()
			emitter := &exitAlertEmitter{}
			shell.SetDuressAlertEmitter(emitter)
			test.lock(shell)
			if emitter.callCount() != 0 {
				t.Fatalf("security path emitted %d alerts", emitter.callCount())
			}
		})
	}
}

func TestShutdownDuressAlertIsExactOnceAndAfterAllCleanup(t *testing.T) {
	shell, service, clipboard, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	var order []string
	service.onPrepareAlert = func() { order = append(order, "prepare") }
	service.onDiscardAndLock = func() { order = append(order, "force-lock") }
	emitter := &exitAlertEmitter{emit: func(context.Context, ...[]byte) error {
		order = append(order, "emit")
		content, cleared, closed := clipboard.state()
		if content != "" || !cleared || !closed {
			t.Error("shutdown emitted before clipboard clear/close")
		}
		if len(shell.screenEntries) != 0 || len(shell.screenTexts) != 0 ||
			len(shell.screenFlows) != 0 || shell.credentials != nil {
			t.Error("shutdown emitted before secret/UI cleanup")
		}
		return nil
	}}
	shell.SetDuressAlertEmitter(emitter)

	shell.Shutdown()
	shell.ShutdownAfterDriver()
	shell.Shutdown()

	if emitter.callCount() != 1 {
		t.Fatalf("repeated shutdown emitted %d alerts, want 1", emitter.callCount())
	}
	if len(order) != 4 || order[0] != "prepare" ||
		order[1] != "force-lock" || order[2] != "force-lock" ||
		order[3] != "emit" {
		t.Fatalf("shutdown order = %v", order)
	}
}

func TestCloseAndPostDriverShutdownEmitAtMostOnce(t *testing.T) {
	shell, _, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)

	shell.closeWindow()
	shell.ShutdownAfterDriver()

	if emitter.callCount() != 1 {
		t.Fatalf("close/post-driver emitted %d alerts, want 1", emitter.callCount())
	}
}

func TestAppQuitOnClosedFallbackEmitsOnce(t *testing.T) {
	shell, _, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)
	shell.Show()

	shell.app.Quit()
	shell.ShutdownAfterDriver()

	if emitter.callCount() != 1 {
		t.Fatalf("App.Quit fallback emitted %d alerts, want 1", emitter.callCount())
	}
}

func TestStoppedFallbackIsDriverIndependentAndExactOnce(t *testing.T) {
	shell, _, clipboard, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)

	shell.ShutdownAfterDriver()
	shell.ShutdownAfterDriver()

	if emitter.callCount() != 1 {
		t.Fatalf("stopped fallback emitted %d alerts, want 1", emitter.callCount())
	}
	_, _, closed := clipboard.state()
	if !closed {
		t.Fatal("stopped fallback did not close the clipboard adapter")
	}
}

func TestShutdownEmitterFailureAndTimeoutStillCleanUp(t *testing.T) {
	tests := []struct {
		name string
		emit func(context.Context, ...[]byte) error
	}{
		{"failure", func(context.Context, ...[]byte) error {
			return errors.New("player unavailable")
		}},
		{"timeout", func(ctx context.Context, _ ...[]byte) error {
			<-ctx.Done()
			return ctx.Err()
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			shell, service, clipboard, cleanup := newDuressExitShell(t, false)
			defer cleanup()
			shell.duressAlertTimeout = 10 * time.Millisecond
			shell.SetDuressAlertEmitter(&exitAlertEmitter{emit: test.emit})
			started := time.Now()

			shell.Shutdown()

			if elapsed := time.Since(started); elapsed > time.Second {
				t.Fatalf("shutdown blocked for %v", elapsed)
			}
			if service.duressSession {
				t.Fatal("shutdown left vault unlocked")
			}
			content, cleared, closed := clipboard.state()
			if content != "" || !cleared || !closed {
				t.Fatal("shutdown did not clear and close clipboard")
			}
			if len(shell.screenEntries) != 0 || shell.credentials != nil {
				t.Fatal("shutdown did not clear presented secrets")
			}
		})
	}
}

func TestPrimaryManualLockDoesNotEmit(t *testing.T) {
	shell, service, _, cleanup := newDuressExitShell(t, false)
	defer cleanup()
	service.duressSession = false
	emitter := &exitAlertEmitter{}
	shell.SetDuressAlertEmitter(emitter)

	shell.manualLock()

	if emitter.callCount() != 0 {
		t.Fatalf("primary lock emitted %d alerts", emitter.callCount())
	}
}

func TestFailedAndBiometricUnlockNeverEmit(t *testing.T) {
	t.Run("failed password unlock", func(t *testing.T) {
		shell, service, _, cleanup := newDuressExitShell(t, false)
		defer cleanup()
		service.duressSession = false
		service.openErr = application.ErrAuthentication
		emitter := &exitAlertEmitter{}
		shell.SetDuressAlertEmitter(emitter)

		if err := shell.controller.Unlock("wrong password"); !errors.Is(err, application.ErrAuthentication) {
			t.Fatalf("Unlock error = %v", err)
		}
		if emitter.callCount() != 0 {
			t.Fatalf("failed unlock emitted %d alerts", emitter.callCount())
		}
	})

	t.Run("biometric unlock", func(t *testing.T) {
		store := &countingKeyStore{}
		shell, cleanup := newEnrolledShell(t, store)
		defer cleanup()
		emitter := &exitAlertEmitter{}
		shell.SetDuressAlertEmitter(emitter)

		if err := shell.controller.UnlockWithBiometrics(); err == nil {
			t.Fatal("biometric test store unexpectedly unlocked")
		}
		if emitter.callCount() != 0 {
			t.Fatalf("biometric unlock emitted %d alerts", emitter.callCount())
		}
	})
}

func equalStrings(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}
