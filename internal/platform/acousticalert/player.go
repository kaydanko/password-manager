package acousticalert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/ebitengine/oto/v3"
)

const playbackPollInterval = 2 * time.Millisecond

var (
	ErrInvalidPlaybackContext = errors.New("invalid acoustic alert playback context")
	ErrPlayerUnavailable      = errors.New("acoustic alert player unavailable")
	ErrPlaybackFailed         = errors.New("acoustic alert playback failed")
	ErrPlaybackInterrupted    = errors.New("acoustic alert playback interrupted")
)

// Player is the small portion of oto.Player needed for bounded playback.
// Tests and the composition root can inject deterministic implementations.
type Player interface {
	Play()
	Pause()
	IsPlaying() bool
	Err() error
}

// PlayerSource creates a paused player for one complete raw PCM byte stream.
type PlayerSource interface {
	NewPlayer(context.Context, []byte) (Player, error)
}

// Emitter generates and synchronously plays one two-record alert sequence.
type Emitter struct {
	source       PlayerSource
	pollInterval time.Duration
}

// NewEmitter uses an injected source and never initializes an audio device by
// itself.
func NewEmitter(source PlayerSource) *Emitter {
	return &Emitter{source: source, pollInterval: playbackPollInterval}
}

// NewOtoEmitter uses the process-wide lazily initialized Oto context. Merely
// constructing the emitter does not open an audio device.
func NewOtoEmitter() *Emitter {
	return NewEmitter(productionOtoSource)
}

// Emit plays exactly one COMPROMISE/SOS sequence. The caller owns the bounded
// context. Cancellation or deadline expiry always pauses an active player.
func (emitter *Emitter) Emit(ctx context.Context, records ...[]byte) error {
	if ctx == nil {
		return ErrInvalidPlaybackContext
	}
	if emitter == nil || emitter.source == nil {
		return ErrPlayerUnavailable
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrPlaybackInterrupted, err)
	}
	pcm, err := GeneratePCM(records...)
	if err != nil {
		return err
	}
	player, err := emitter.source.NewPlayer(ctx, pcm)
	if errors.Is(err, ErrPlaybackInterrupted) {
		return err
	}
	if err != nil || player == nil {
		return ErrPlayerUnavailable
	}

	player.Play()
	interval := emitter.pollInterval
	if interval <= 0 {
		interval = playbackPollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := player.Err(); err != nil {
			player.Pause()
			return ErrPlaybackFailed
		}
		if !player.IsPlaying() {
			return nil
		}
		select {
		case <-ctx.Done():
			player.Pause()
			return fmt.Errorf("%w: %w", ErrPlaybackInterrupted, ctx.Err())
		case <-ticker.C:
		}
	}
}

type playerContext interface {
	newPlayer(io.Reader) Player
}

type contextFactory func() (playerContext, <-chan struct{}, error)

type lazyOtoSource struct {
	once    sync.Once
	factory contextFactory
	context playerContext
	ready   <-chan struct{}
	err     error
}

func newLazyOtoSource(factory contextFactory) *lazyOtoSource {
	return &lazyOtoSource{factory: factory}
}

func (source *lazyOtoSource) NewPlayer(
	ctx context.Context,
	pcm []byte,
) (Player, error) {
	if ctx == nil {
		return nil, ErrInvalidPlaybackContext
	}
	source.once.Do(func() {
		if source.factory == nil {
			source.err = ErrPlayerUnavailable
			return
		}
		source.context, source.ready, source.err = source.factory()
		if source.err == nil && (source.context == nil || source.ready == nil) {
			source.err = ErrPlayerUnavailable
		}
	})
	if source.err != nil {
		return nil, ErrPlayerUnavailable
	}
	select {
	case <-source.ready:
		return source.context.newPlayer(bytes.NewReader(pcm)), nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrPlaybackInterrupted, ctx.Err())
	}
}

type otoContext struct {
	context *oto.Context
}

func (context otoContext) newPlayer(reader io.Reader) Player {
	return context.context.NewPlayer(reader)
}

func createOtoContext() (playerContext, <-chan struct{}, error) {
	// This matches the tagged v3.4.0 API exactly. Oto supports only one Context
	// per process, so productionOtoSource below is the sole owner.
	context, ready, err := oto.NewContext(&oto.NewContextOptions{
		SampleRate:   SampleRate,
		ChannelCount: 1,
		Format:       oto.FormatSignedInt16LE,
	})
	if err != nil {
		return nil, nil, err
	}
	return otoContext{context: context}, ready, nil
}

var productionOtoSource = newLazyOtoSource(createOtoContext)
