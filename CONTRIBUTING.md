# Contributing to Password manager

Thank you for considering a contribution.

Password manager stores secrets that users cannot regenerate if we lose or corrupt
them. That single fact drives most of the rules below. They are not ceremony:
each one exists because the corresponding failure would be expensive and, in
several cases, silent.

Please also read the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Security vulnerabilities do not go in the issue tracker.** Follow
  [SECURITY.md](SECURITY.md) for private reporting.
- **Read the relevant ADR first.** [`docs/adr/`](docs/adr/README.md) records why
  the cryptography, container format, and publication protocol are the way they
  are. Most "why not just…" questions are answered there, including the
  alternatives that were rejected and the reason each lost.
- **Open an issue before a large change.** A design discussion is cheaper than
  a rejected pull request.

## Development setup

You need a patched Go 1.26 toolchain (1.26.5 or newer) and a C compiler, since
Fyne's desktop driver uses CGO.

| Platform | Additional requirements |
| --- | --- |
| macOS | Xcode command-line tools |
| Linux | `gcc libasound2-dev libgl1-mesa-dev xorg-dev libwayland-dev libxkbcommon-dev` |
| Windows | MinGW-w64 (UCRT64) on `PATH` |

```sh
git clone <repository-url>
cd password-manager
go mod download
make check
```

## The gate

`make check` runs everything CI runs, except the platform-specific native
builds:

```sh
make check
```

That is formatting, `go mod tidy` verification, the full test suite, the race
detector, `go vet`, `staticcheck`, `govulncheck`, and both fuzz smoke targets.
Run it before opening a pull request. `make help` lists the individual targets.

## Architecture rules

The layering in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) is enforced by
executable tests in [`tests/architecture_test.go`](tests/architecture_test.go),
not by review alone. Dependencies point inward:

```
cmd/password-manager  →  internal/ui  →  internal/application
                                              ↓
                              internal/storage → internal/cryptography
                                              ↓
                                       internal/domain
```

In practice this means:

- `internal/ui` must never import `internal/storage` or
  `internal/cryptography`. Go through an application service.
- `internal/domain` imports nothing internal and nothing third-party.
- Only `internal/ui` and the composition root may import `fyne.io/*`. Toolkit
  wiring belongs in `cmd/password-manager/internal/bootstrap`.
- `math/rand` is forbidden module-wide. Use `crypto/rand`. Supplementary
  entropy sources go through `entropy.Pool.Mix` and nowhere else.
- `unsafe` is forbidden in the security core.
- Every new package must be assigned to a layer in the fitness test's layer
  table. An unassigned package fails the build on purpose: placing it is a
  decision, not a detail.

If a rule genuinely needs to change, change the layer table in the same pull
request and explain why. A deliberate, reviewable relaxation is fine; a silent
one is what the tests exist to prevent.

## Security rules

These are non-negotiable in this codebase:

1. **Never log a secret.** No password, key, salt, or decrypted credential in
   any log line, error message, or panic — including during debugging.
2. **Never write plaintext to disk.** Serialization and encryption happen in
   memory; only ciphertext reaches the filesystem, including temporary files.
3. **Never invent cryptography.** Use the vetted primitives already chosen. A
   new primitive or construction needs an ADR.
4. **Do not distinguish a wrong password from tampering** in any error
   returned to a caller or shown to a user. That distinction is an oracle.
5. **Changing the vault format requires a new format version**, compatibility
   tests, a migration path, and an update to
   [`docs/VAULT_FORMAT.md`](docs/VAULT_FORMAT.md). Never reinterpret existing
   PMV1 bytes in place.
6. **Validate before you allocate.** Attacker-controlled lengths are checked
   against fixed bounds first.

## Testing expectations

Tests must fail for the right reason. A test that passes both before and after
your fix is not a regression test.

- **Cryptography and storage**: cover the failure paths, not only the happy
  path. Corrupt containers, truncated files, wrong passwords, unsupported
  versions, concurrent writers, and interrupted publication all have existing
  patterns to follow.
- **Format changes**: add a golden fixture built independently of the current
  seal path. A round-trip test stays green when the encoder and decoder change
  incompatibly together.
- **Concurrency**: anything touching the session, the store, or the UI
  lifecycle must pass `go test -race`.
- **Parsers**: extend the fuzz corpus when you touch container parsing.
- **UI**: the controller is deliberately separable from Fyne. Test behavior
  through it rather than by driving widgets.

## Commit and pull request style

Write commit subjects in the imperative mood, explaining *why* in the body when
the reason is not obvious from the diff:

```
Reject vault JSON outside the documented schema

json.Unmarshal silently discarded unknown fields, so a container could
carry data the documentation promised was rejected. Decode with
DisallowUnknownFields and reject trailing data.
```

A pull request should state what changed, why, how it was verified, and — if it
touches the vault format, the publication protocol, or the threat model —
which ADR governs it or which new ADR it introduces.

## What gets rejected

To save you time, these are declined by default:

- Adding a dependency to `internal/domain`.
- Any change that makes the vault format ambiguous across versions.
- New third-party dependencies without a clear justification. The dependency
  surface of a password manager is part of its attack surface.
- Telemetry, analytics, crash reporting, or any outbound network call.
  Password manager is local-first by design, and that is a product guarantee rather than
  an unimplemented feature.
- Weakening a validation bound to accommodate a specific file. Fix the file or
  version the format.
