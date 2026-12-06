package acousticalert

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

func TestEmitterFakePlayerSuccess(t *testing.T) {
	t.Parallel()
	player := &fakePlayer{}
	source := &fakePlayerSource{player: player}
	emitter := NewEmitter(source)
	if err := emitter.Emit(context.Background(), testRecord(1), testRecord(2)); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if player.playCalls != 1 || player.pauseCalls != 0 {
		t.Fatalf("Play/Pause calls = %d/%d, want 1/0", player.playCalls, player.pauseCalls)
	}
	if source.pcmBytes == 0 || source.pcmBytes > MaxPCMBytes {
		t.Fatalf("source PCM bytes = %d", source.pcmBytes)
	}
}

func TestEmitterFakePlayerError(t *testing.T) {
	t.Parallel()
	player := &fakePlayer{err: errors.New("device error")}
	emitter := NewEmitter(&fakePlayerSource{player: player})
	err := emitter.Emit(context.Background(), testRecord(3), testRecord(4))
	if !errors.Is(err, ErrPlaybackFailed) {
		t.Fatalf("Emit error = %v, want playback failed", err)
	}
	if player.pauseCalls != 1 {
		t.Fatalf("Pause calls = %d, want 1", player.pauseCalls)
	}
}

func TestEmitterTimeoutPausesPlayer(t *testing.T) {
	t.Parallel()
	player := &fakePlayer{playing: true}
	emitter := NewEmitter(&fakePlayerSource{player: player})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := emitter.Emit(ctx, testRecord(5), testRecord(6))
	if !errors.Is(err, ErrPlaybackInterrupted) {
		t.Fatalf("Emit error = %v, want playback interrupted", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Emit error = %v, want deadline cause", err)
	}
	if player.pauseCalls != 1 {
		t.Fatalf("Pause calls = %d, want 1", player.pauseCalls)
	}
}

func TestEmitterSourceError(t *testing.T) {
	t.Parallel()
	emitter := NewEmitter(&fakePlayerSource{err: errors.New("unavailable")})
	if err := emitter.Emit(context.Background(), testRecord(7), testRecord(8)); !errors.Is(err, ErrPlayerUnavailable) {
		t.Fatalf("source error = %v, want unavailable", err)
	}
}

func TestLazyOtoSourceInitializesContextExactlyOnce(t *testing.T) {
	t.Parallel()
	ready := make(chan struct{})
	close(ready)
	player := &fakePlayer{}
	contextAdapter := &fakePlayerContext{player: player}
	var factoryCalls atomic.Int32
	source := newLazyOtoSource(func() (playerContext, <-chan struct{}, error) {
		factoryCalls.Add(1)
		return contextAdapter, ready, nil
	})

	for range 2 {
		got, err := source.NewPlayer(context.Background(), []byte{1, 2})
		if err != nil {
			t.Fatalf("NewPlayer: %v", err)
		}
		if got != player {
			t.Fatal("NewPlayer returned the wrong player")
		}
	}
	if got := factoryCalls.Load(); got != 1 {
		t.Fatalf("context factory calls = %d, want 1", got)
	}
	if contextAdapter.playerCalls != 2 {
		t.Fatalf("context player calls = %d, want 2", contextAdapter.playerCalls)
	}
}

func TestLazyOtoSourceReadyWaitHonorsContext(t *testing.T) {
	t.Parallel()
	ready := make(chan struct{})
	var factoryCalls atomic.Int32
	source := newLazyOtoSource(func() (playerContext, <-chan struct{}, error) {
		factoryCalls.Add(1)
		return &fakePlayerContext{player: &fakePlayer{}}, ready, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.NewPlayer(ctx, nil); !errors.Is(err, ErrPlaybackInterrupted) {
		t.Fatalf("NewPlayer error = %v, want interrupted", err)
	}
	close(ready)
	if _, err := source.NewPlayer(context.Background(), nil); err != nil {
		t.Fatalf("second NewPlayer: %v", err)
	}
	if got := factoryCalls.Load(); got != 1 {
		t.Fatalf("context factory calls = %d, want 1", got)
	}
}

type fakePlayerSource struct {
	player   Player
	err      error
	pcmBytes int
}

func (source *fakePlayerSource) NewPlayer(
	_ context.Context,
	pcm []byte,
) (Player, error) {
	source.pcmBytes = len(pcm)
	return source.player, source.err
}

type fakePlayer struct {
	playing    bool
	err        error
	playCalls  int
	pauseCalls int
}

func (player *fakePlayer) Play() {
	player.playCalls++
}

func (player *fakePlayer) Pause() {
	player.pauseCalls++
	player.playing = false
}

func (player *fakePlayer) IsPlaying() bool {
	return player.playing
}

func (player *fakePlayer) Err() error {
	return player.err
}

type fakePlayerContext struct {
	player      Player
	playerCalls int
}

func (context *fakePlayerContext) newPlayer(reader io.Reader) Player {
	context.playerCalls++
	_, _ = io.ReadAll(reader)
	return context.player
}
