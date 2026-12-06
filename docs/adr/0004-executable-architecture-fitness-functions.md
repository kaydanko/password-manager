# ADR-0004: Enforce the dependency rule with executable fitness functions

## Status

Accepted

## Context

[ADR-0003](0003-clean-architecture-layering.md) defines a layering whose whole
value depends on it actually holding. A documented dependency rule decays
predictably: someone needs a value from an inner package, adds the import, the
tests pass, review does not catch it because the diff looks reasonable, and the
architecture is now aspirational.

This is not hypothetical. When the check described here was first written, it
immediately found a real violation: `internal/platform/clipboard` imported
`fyne.io/fyne/v2` for a convenience constructor, which made a "platform
adapter" quietly toolkit-specific.

A further subtlety applies to this codebase. Asking `go list` for a package's
imports resolves build constraints for the *current* GOOS, so on macOS it
silently skips `file_lock_windows.go` and `atomic_replace_windows.go`. A rule
that only holds on the maintainer's operating system is not a rule.

## Decision

We enforce the architecture with executable fitness functions in `tests/`,
which run as ordinary Go tests in the normal `go test ./...` gate.

The tests parse every `.go` file in the module with `go/parser`, deliberately
ignoring build constraints so platform-specific sources are covered on every
host. The enforced rules are:

- `TestDependencyRule` — every package is assigned to a declared layer and may
  import only the internal packages that layer permits.
- `TestUIFrameworkIsConfinedToPresentation` — only `internal/ui` and the
  composition root may import `fyne.io/*`.
- `TestNoWeakRandomness` — `math/rand` and `math/rand/v2` are forbidden
  everywhere in the module.
- `TestDomainHasNoThirdPartyDependencies` — the domain layer stays
  standard-library-only.
- `TestUnsafeIsAbsentFromSecurityCore` — `unsafe` may not appear in the
  packages handling keys, ciphertext, or credentials.
- `TestEveryLayerPrefixExists` — every declared rule matches at least one real
  package, so a renamed package cannot make a rule silently stop enforcing
  anything.

The layer table in the test file is the single machine-readable source of truth
for the dependency rule. Failure messages name the file, the layer, the
offending import, the permitted set, and the rationale.

## Consequences

The architecture diagram in `docs/ARCHITECTURE.md` is verifiable rather than
decorative. A violating import fails CI on the commit that introduces it, with
a message that explains the constraint instead of merely reporting it.

Adding a package is now a deliberate act: an unassigned package fails
`TestDependencyRule`, which forces a conscious decision about where it belongs.

Deliberately relaxing a rule requires editing the layer table, which makes the
relaxation a reviewable diff rather than an invisible import.

The cost is a second place to update during legitimate restructuring, and the
rules are import-level only. They constrain direction of dependency, not
quality of design: they cannot detect a well-layered but badly factored
abstraction.

`TestNoWeakRandomness` is intentionally blunt. It bans `math/rand` even for
non-security uses such as jitter, on the grounds that a per-use judgement call
is exactly what fails under time pressure in a password manager.

## Alternatives considered

**Code review alone.** The mechanism that already failed to prevent the
clipboard violation. Review is necessary but is not a reliable ratchet.

**A linter plugin such as `depguard` or `go-arch-lint`.** Capable and
configurable, but adds a dependency and a config format, and most operate on
resolved packages, inheriting the build-constraint blind spot that motivated
the custom check.

**`go list` in a shell script.** Simple, but skips files excluded by build tags
on the current platform, which is precisely the case this codebase needs
covered, and produces failure output with no rationale.
