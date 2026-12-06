# Plan: encrypted acoustic duress alert

Target: the existing duress-vault exit paths in `internal/application`,
`internal/ui`, `internal/platform`, and the bootstrap composition root.

Product wording: Password Manager has a local vault, not an account. In this
plan, "logout" means an explicit **Lock vault** action. A configured alert is
also attempted when the application closes while the duress vault is still
unlocked. Focus loss and inactivity auto-lock are deliberately excluded so an
ordinary Alt-Tab cannot unexpectedly expose the duress feature.

The transport is intentionally described as **encrypted data sent over FSK**.
FSK is modulation, not encryption. A compatible, already-paired listener with
the recipient private key is required; an ordinary nearby phone will not react.

## Phase 0 — Documentation discovery (complete)

### Repository sources and integration contract

- `docs/adr/0015-duress-decoy-vault.md:19-63`,
  `docs/ARCHITECTURE.md:69-95,149-186`, and
  `docs/THREAT_MODEL.md:155-180` define the decoy-vault behavior and current
  trust boundary.
- `internal/application/vault_service.go:281-337` authenticates both vaults and
  sets `service.duress`; `IsDuressSession() bool` at lines 187-191 is true only
  while the decoy vault is unlocked.
- `internal/application/vault_service.go:426-455` proves that `Lock` and
  `DiscardAndLock` clear queryable duress state. Alert records must therefore
  be prepared before either call.
- `internal/ui/feedback.go:62-110` is the explicit Lock-vault path. Copy its
  existing unsaved-change confirmation flow: prepare before locking, emit only
  after a successful lock or confirmed force-lock, and discard the prepared
  records if the user cancels.
- `internal/ui/shell.go:356-392` is the close intercept and pre-driver shutdown
  path. `internal/ui/lifecycle.go:463-508` is the exactly-once cleanup boundary.
  Copy its `sync.Once` and driver-present/post-driver split.
- `cmd/password-manager/internal/bootstrap/run.go:273-426` is the only
  composition root. Copy the existing injectable dependency pattern from
  `Options`, the clipboard adapter, and lifecycle hooks.
- `tests/architecture_test.go:25-115` requires platform adapters to remain
  leaves. UI may use application and platform APIs; platform code must not
  import application, storage, or UI.
- Test patterns to copy:
  `internal/ui/controller_test.go:746-817` (shutdown ordering/idempotence),
  `cmd/password-manager/internal/bootstrap/run_test.go:44-152` (injectable
  lifecycle and post-driver restrictions), and
  `internal/cryptography/xchacha20poly1305_test.go` (cryptographic negative
  tests without secret-bearing errors).

### Verified external APIs

| API | Primary source | Use |
| --- | --- | --- |
| `box.SealAnonymous(out, message []byte, recipient *[32]byte, rand io.Reader) ([]byte, error)` | `golang.org/x/crypto@v0.54.0/nacl/box/box.go:120` | Anonymous public-key encryption for a paired listener; adds `box.AnonymousOverhead` (48 bytes) |
| `box.OpenAnonymous(out, box []byte, publicKey, privateKey *[32]byte) ([]byte, bool)` | same file, line 147 | Golden decoder/negative tests |
| `box.GenerateKey(rand io.Reader)` | same file, line 61 | Synthetic receiver keys in tests only |
| `fyne.Window.SetCloseIntercept(func())` | `fyne.io/fyne/v2@v2.8.0/window.go:64-89` | Existing cancellable user-close path |
| `fyne.Window.SetOnClosed(func())` | same interface; GLFW implementation `internal/driver/glfw/window.go:197-207` | Pre-driver fallback for ordinary `App.Quit()` |
| `Lifecycle.SetOnStopped(func())` | `fyne.io/fyne/v2@v2.8.0/app.go:14-40` | Driver-independent fallback; Fyne waits for it, but native UI/clipboard calls are forbidden |
| `oto.NewContext(*oto.NewContextOptions) (*oto.Context, chan struct{}, error)` | `github.com/ebitengine/oto/v3@v3.4.0/context.go:35-161` | One reusable raw-PCM output context |
| `(*oto.Context).NewPlayer(io.Reader) *oto.Player` | same source | Play signed 16-bit little-endian mono PCM |
| `Player.Play`, `Pause`, `IsPlaying`, `Err` | `oto/v3@v3.4.0/player.go:23-94` | Bounded synchronous playback |

Oto v3.4.0 uses AudioToolbox on macOS and WASAPI/WinMM on Windows without CGO.
Its Linux backend needs ALSA development headers through CGO, so CI and Linux
packaging must install `libasound2-dev` (or the distribution equivalent).

### Allowed protocol profile

- Plaintext record (fixed length, no credentials or vault names): version,
  event kind, UTC Unix timestamp, random 128-bit event ID, and random stable
  128-bit device ID.
- Encrypt `COMPROMISE` and `SOS` as two independent anonymous boxes using the
  paired receiver's 32-byte public key and `crypto/rand`. The records share the
  event ID but receive independent ephemeral keys/nonces inside `SealAnonymous`.
- Wire record: `"PMA1" || wire_version || uint16(ciphertext_length) || sealed`.
  Duplicate and validate the semantic version inside the encrypted plaintext.
- HDLC-style envelope copied from RFC 1662: `0x7e` flag, LSB-first bits, bit
  stuffing after five consecutive one bits, and CRC-16/X-25 (`0x8408`
  reflected, initial `0xffff`, complemented result, low byte first). The
  standard `"123456789" -> 0x906e` check value is a required test. CRC is only
  a noisy-channel check; it never replaces cryptographic authentication.
- Versioned V.23-inspired audio profile: 48 kHz mono signed-int16 PCM,
  1200 baud, 1300 Hz mark, 2100 Hz space, continuous phase, flag preamble,
  `COMPROMISE`, a short guard interval, then `SOS`.

Primary protocol references:

- RFC 1662 framing/FCS: <https://www.rfc-editor.org/rfc/rfc1662.html>
- ITU-T V.23 modem profile: <https://www.itu.int/rec/T-REC-V.23/en>
- RFC 4086 randomness: <https://www.rfc-editor.org/rfc/rfc4086.html>
- Official `x/crypto/nacl/box` package documentation:
  <https://pkg.go.dev/golang.org/x/crypto/nacl/box>

### Guards against invented or unsafe APIs

- Do not call `IsDuressSession` after locking; the result is already false.
- Do not trigger on `SetOnExitedForeground`; Fyne emits it for ordinary desktop
  focus loss. There is no Fyne `SetOnQuit`, `OnDeviceLocked`, or OS logout API.
- Do not store a receiver private key, symmetric alert key, vault key, master
  password, or ciphertext plaintext in Fyne preferences. The stored recipient
  public key, enable flag, and random device ID are non-secret.
- Do not claim anonymous sealed boxes authenticate the sending device. They
  provide confidentiality and ciphertext integrity to the recipient, while
  timestamp/event-ID deduplication only limits replay handling at the receiver.
- Do not shell out to `afplay`, PowerShell, `aplay`, or `paplay`.
- Do not create multiple Oto contexts, wait forever for hardware, or rely on
  deprecated `Player.Close()` to flush.
- Audio failure must never prevent UI clearing, vault locking, clipboard
  clearing, storage close, or process exit.

## Phase 1 — Specify and test the encrypted record

1. Add an ADR for the acoustic trust boundary, anonymous recipient encryption,
   exact PMA1 plaintext/wire layouts, replay guidance, and residual risks.
2. Add a small anonymous-box wrapper to `internal/cryptography`, copying the
   exact `SealAnonymous`/`OpenAnonymous` signatures above and enforcing exact
   32-byte keys and bounded plaintext/ciphertext sizes before allocation.
3. Extend the application service/controller with a method that, only during
   an active duress session, prepares the two encrypted PMA1 records from a
   validated recipient public key and caller-supplied device ID. Keep packet
   creation before lock and return opaque ciphertext records to presentation.
4. Use `crypto/rand` for the event/device identifiers and the box randomness;
   wipe temporary plaintext buffers after sealing. Return stable, secret-free
   errors.

Verification:

- Round-trip both kinds with a synthetic `box.GenerateKey` receiver.
- Wrong receiver, truncated data, bad version, oversize length, and mutation
  fail without exposing low-level plaintext/key material.
- Primary sessions and locked services refuse preparation.
- Two records share one event ID, have different ciphertext, contain no vault
  name/credential data, and remain under the documented maximum size.

Anti-pattern guard: no PMV1 format/schema change and no use of the vault/session
key in the acoustic protocol.

## Phase 2 — Implement deterministic framing and FSK PCM

1. Add `internal/platform/acousticalert` as a leaf package. It receives only
   opaque encrypted records.
2. Implement exact-length PMA1 framing, RFC-1662 FCS, flags/bit stuffing, and
   continuous-phase V.23-profile PCM generation. Use integer-bounded lengths
   and pre-compute the maximum PCM allocation.
3. Add an injected `Player` interface and deterministic fake. Production uses
   one lazily initialized Oto v3.4.0 context and a context deadline; timeout
   pauses the player and returns without delaying shutdown further.
4. Add Oto v3.4.0, update Linux CI/package prerequisites, run `go mod tidy`, and
   keep audio initialization lazy so unconfigured/test runs never open a device.

Verification:

- Golden FCS, stuffed-bit, sample-count, tone-frequency, phase-continuity, and
  full-frame PCM hash/vector tests.
- Invalid/oversize record rejection and fuzz smoke for the framer.
- Fake-player tests for success, device error, timeout, and exactly-one context
  initialization.
- Native build on macOS plus repository Linux/Windows build jobs.

Anti-pattern guard: platform package imports no application/UI/storage/Fyne;
CRC is never described as authentication.

## Phase 3 — Pairing configuration without secret persistence

1. Add a primary-session-only card to **Security & Backup**. Accept a
   Base64URL-encoded 32-byte listener public key, validate it before saving,
   generate a 128-bit device ID with `crypto/rand`, and store only public key,
   device ID, and enable flag in Fyne preferences.
2. Hide the card completely inside the duress vault, matching the existing
   `duressCard` disclosure rule. Explain in the primary UI that the receiver
   must be installed and listening, the sound is audible, sender identity is
   not cryptographically authenticated, and delivery is not guaranteed.
3. Provide disable/re-pair controls. Never render the receiver private key and
   never offer a misleading "test SOS" that a listener could treat as real.

Verification:

- Preference round trip, invalid Base64/key length, enable/disable, fresh
  device ID on re-pair, and duress-session concealment tests.
- UI copy and layout tests stay within existing responsive bounds.

Anti-pattern guard: configuration errors are shown only in the primary vault;
duress alert failures remain silent in the coerced session.

## Phase 4 — Integrate exact-once exit behavior

1. Add one UI helper that snapshots and prepares an alert only when all three
   conditions hold: active duress session, enabled configuration, valid public
   key/device ID. Keep the result as opaque ciphertext.
2. Manual lock: prepare before `Controller.Lock`; after a successful lock call
   `finishLock` first, then play. For the dirty path, prepare once but play only
   after the user confirms `ForceLock`; cancellation discards it.
3. Close: inside the existing exactly-once shutdown boundary, prepare before
   the first `ForceLock`, complete all secret/UI/clipboard cleanup, then play
   synchronously with a short deadline before storage closes.
4. Register `Window.SetOnClosed` as the ordinary `App.Quit` fallback and use
   `SetOnStopped` only for driver-independent shutdown/playback. Ensure the
   shared once/state machine prevents close, stopped, and post-run cleanup from
   emitting duplicates.
5. Treat player/preparation errors as silent best effort. They may be observed
   only through injected test doubles, never secret-bearing UI or logs.

Verification:

- Primary, biometric, failed-unlock, auto-lock, and focus-loss paths emit zero.
- Manual duress lock emits `COMPROMISE` then `SOS` after secrets are cleared.
- Cancelled dirty lock emits zero; confirmed dirty lock emits once.
- Window close, `App.Quit`, stopped fallback, and repeated shutdown emit at
  most one two-record sequence per duress session.
- Player failure/timeout still leaves the vault locked, clipboard cleared,
  jobs drained, store closed, and exit unblocked.

Anti-pattern guard: never launch an untracked playback goroutine immediately
before Quit, and never access widgets/windows/native clipboard post-driver.

## Phase 5 — Documentation and verification gates

1. Update `README.md`, `docs/HOW_TO.md`, `docs/ARCHITECTURE.md`,
   `docs/THREAT_MODEL.md`, `docs/SECURITY.md`, `SECURITY.md`, ADR index, and
   Linux build instructions. Document PMA1 and the exact receiver contract.
2. State the residual risks plainly: audible disclosure to a coercer; mute,
   headphones/Bluetooth routing, distance/noise, microphone filtering, listener
   permissions/sleep, false alerts due to anonymous sender, replay unless the
   listener deduplicates, and no guarantee under force-kill/crash/power loss or
   OS shutdown deadlines.
3. Run the repository gates from `docs/AI_RULES.md`: formatting, tidy/verify,
   full and race tests, vet, staticcheck, govulncheck, storage fuzz smokes, and
   native build. Record any pre-existing toolchain advisory separately.
4. Hardware QA: decode golden and live output on representative macOS,
   Windows, and Linux hardware at different volume/noise/distance levels before
   describing the feature as production-ready.

## Definition of done

The feature is complete only when an explicitly paired receiver can decrypt
both record kinds from real speaker-to-microphone audio, lifecycle tests prove
at-most-once best-effort emission after secret cleanup, and documentation does
not claim guaranteed delivery, device compromise detection, sender
authentication, or automatic behavior by arbitrary nearby devices.

## Implementation outcome (2026-08-06)

Phases 1 through 4 are implemented on the sender side. Automated tests cover
anonymous-box round trips and negative cases, fixed PMA1 lengths, CRC and bit
stuffing vectors, deterministic FSK PCM, bounded playback, pairing validation,
primary/duress concealment, and exactly-once manual-lock/shutdown behavior.
Phase 5 documentation now records the exact protocol, listener obligations,
trigger exclusions, and residual risks, and Linux build inputs include ALSA
development headers.

The end-to-end definition of done is intentionally still open. This repository
does not contain a compatible receiver, and no representative macOS, Windows,
or Linux speaker-to-microphone hardware run has decrypted both live records.
The shipped state is therefore a software-verified, best-effort sender, not a
production-qualified delivery system or a guarantee that any nearby device
will receive an alert.
