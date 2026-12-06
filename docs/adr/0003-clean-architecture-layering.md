# ADR-0003: Clean Architecture layering with inward dependencies

## Status

Accepted

## Context

Two forces shaped the internal structure.

The first is longevity of the core. The vault format, the key derivation, and
the credential model must outlive the interface. Fyne is the newest and least
certain part of the stack (see [ADR-0002](0002-go-and-fyne-for-one-codebase.md)),
and mobile platforms may eventually want native interfaces. If presentation
code reaches into storage or cryptography directly, replacing the interface
means re-auditing the security core.

The second is reviewability. Cryptographic and persistence code is only
tractable to review when it can be read in isolation, without a UI toolkit in
its import graph. A package that imports Fyne cannot be reasoned about, fuzzed,
or cross-compiled independently.

## Decision

We organize the module into layers whose dependencies point inward only:

```
        cmd/password-manager  (composition root: knows everything)
                  |
        internal/ui           (presentation)
                  |
        internal/application  (orchestration, use cases)
                  |
  internal/storage  ->  internal/cryptography
                  |
        internal/domain       (entities; imports nothing internal)
```

Concretely:

- `internal/domain` imports no other internal package and no third-party
  package. It is entities and lifecycle state only.
- `internal/cryptography`, `internal/generator`, and `internal/platform/*` are
  leaves: self-contained capabilities with no internal dependencies.
- `internal/storage` composes `internal/cryptography` to persist ciphertext.
- `internal/application` orchestrates domain, cryptography, and storage, and
  exposes the use cases the interface calls.
- `internal/ui` reaches persistence and cryptography *only* through
  `internal/application`. It never imports `storage` or `cryptography`.
- `cmd/password-manager/internal/bootstrap` is the composition root and the one
  place permitted to know every concrete implementation and wire them together.

Dependency inversion is applied where the direction would otherwise be wrong:
`application` defines the `VaultStorage` port it needs, and the composition
root supplies the concrete `storage.FileStore`.

## Consequences

The security core is reviewable and testable without a display. `go test` on
`internal/cryptography`, `internal/storage`, and `internal/application` runs
headless, under the race detector, and under fuzzing.

The core cross-compiles to all desktop and mobile targets as ordinary Go code,
which CI verifies separately from the GUI build. A future native interface can
consume the same application services.

The cost is indirection. Wiring lives in the composition root rather than at
the point of use, so tracing a dependency means reading `bootstrap`. For a
codebase this size that indirection is a real, if modest, tax on newcomers.

A second cost is that the layering is a convention, and conventions decay. That
concern is addressed separately in
[ADR-0004](0004-executable-architecture-fitness-functions.md).

## Alternatives considered

**Flat package layout.** Fewer packages and no indirection, appropriate for a
small tool. Rejected because Go's import cycle rule is then the only structural
constraint, and it permits presentation code to call cryptography directly.

**Hexagonal architecture with ports and adapters everywhere.** Essentially the
same dependency discipline with heavier vocabulary. We apply dependency
inversion at the one boundary that needs it — persistence — rather than
uniformly, because a port with exactly one implementation and no test double
adds ceremony without buying isolation.

**Layering by technical kind (`models/`, `services/`, `handlers/`).** Rejected
because it groups unrelated things that change for unrelated reasons and gives
no guidance on permitted dependency direction.
