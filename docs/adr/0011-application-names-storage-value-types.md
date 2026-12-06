# ADR-0011: Application names storage value types

## Status

Accepted

## Context

[ADR-0003](0003-clean-architecture-layering.md) states that dependencies point
inward. `internal/application` is inside `internal/storage`, so a strict
reading says application must not name anything from storage.

The implementation does not fully satisfy that reading. `application` defines
the port it depends on:

```go
type VaultStorage interface {
    Create(name string, container []byte) (storage.Revision, error)
    Load(name string) ([]byte, storage.Revision, error)
    Save(name string, container []byte, expected storage.Revision) (storage.Revision, error)
    ReplacePassword(name string, backup, primary []byte, expected storage.Revision) (storage.Revision, error)
    Destroy(name string) error
}
```

The *interface* is correctly owned by the inner layer — dependency inversion is
applied, and the composition root injects the concrete `storage.FileStore`. But
its signatures name `storage.Revision`, and the service holds a
`*storage.Session` and compares against `storage.ErrDurabilityUncertain`.

A purist would remove this by defining application-local equivalents and
translating at the boundary. This ADR records why we did not, because the
coupling is visible to any reviewer and would otherwise look like an oversight.

## Decision

`internal/application` may name value types, sentinel errors, and the key
session from `internal/storage`. These are treated as a shared kernel: stable,
behavior-light types that both layers agree on.

What remains forbidden, and is enforced by the fitness functions, is the
direction that actually matters: `internal/storage` must not import
`internal/application`, and `internal/ui` must not import `internal/storage` at
all.

## Consequences

The port stays honest about what persistence actually guarantees.
`Revision` is a compare-and-swap token and `ErrDurabilityUncertain` is a real,
distinct outcome of the publication protocol
([ADR-0008](0008-atomic-publication-with-revision-cas.md)). Duplicating them as
application-local types and translating at the boundary would produce two
parallel vocabularies for one concept, and the translation layer would be a
place for the two definitions to drift apart — in code whose entire purpose is
not to lose data.

The accepted cost is that `internal/application` cannot be compiled or reused
without `internal/storage` present. In practice this is not the substitution
that matters: the valuable one is swapping the *implementation* behind
`VaultStorage`, which still works, and the test suite exercises it with an
in-memory store.

The risk is that "shared kernel" becomes a licence to move anything into
`storage` and reference it from `application`. The mitigation is scope: only
value types, sentinel errors, and the opaque session may cross. Behavior —
filesystem access, locking, publication — must not.

If `internal/storage` ever grows a dependency of its own that `application`
should not inherit, this decision must be revisited, and the resolution would
be to extract the shared value types into a separate inner package rather than
to duplicate them.

## Alternatives considered

**Application-local `Revision` and error types with translation at the
composition root.** Textbook-correct dependency direction. Rejected because it
creates two names for one concept plus a mapping layer, and a mismatch in that
mapping silently degrades the concurrency guarantee.

**A separate innermost `kernel` package holding shared value types.** This is
the clean resolution and would satisfy both the purist reading and the
practical need. Rejected for v0.1 only on cost/benefit: it moves types without
changing behavior, and the current arrangement is honest and enforced. This is
the preferred option if the pressure described above ever materializes.

**Declare storage an inner layer.** Would make the imports legal by relabeling
rather than by design. Storage performs I/O and platform-specific locking; it
is not an inner concern, and pretending otherwise would weaken the rule that
keeps `ui` away from it.
