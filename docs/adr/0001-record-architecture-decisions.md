# ADR-0001: Record architecture decisions

## Status

Accepted

## Context

Password manager stores irreplaceable secrets. Several of its design choices — the
key derivation function, the container layout, the publication protocol — are
effectively permanent, because changing them means migrating user data that
cannot be regenerated if the migration is wrong.

Code shows *what* was decided. It rarely shows what else was considered, which
constraint eliminated the alternatives, or which risks were knowingly accepted.
Without that record, a later contributor sees an apparently arbitrary
constraint, assumes it is incidental, and removes it. In a security-critical
codebase that failure mode is expensive: the removed constraint is often the
mitigation.

## Decision

We record every architecturally significant decision as a numbered ADR in
`docs/adr/`, using the format described in that directory's README.

A decision is architecturally significant when it is costly to reverse, when it
constrains other components, or when it accepts a security or durability risk
on the user's behalf.

Records are immutable once accepted. Revisiting a decision produces a new
record that supersedes the old one, and the superseded record stays in the
repository.

## Consequences

Reviewers can evaluate a proposed change against the original forces rather
than re-deriving them, and a rejected alternative does not need to be
re-litigated every time someone notices it.

The cost is discipline: a decision made without a record is invisible to this
process, so the practice only works if it is applied while the decision is
being made rather than reconstructed afterwards.

Immutability means the directory accumulates records that no longer describe
the current system. That is intentional. The history of a security decision is
part of its justification, and a reader who only sees the current state cannot
tell which constraints were deliberate.

## Alternatives considered

**Document decisions in code comments.** Comments explain local mechanism well
but have no natural home for a cross-cutting decision, and they are silently
lost when the code they annotate is refactored.

**Keep decisions in commit messages.** Commit messages are immutable and
chronological, which is good, but they are not discoverable: finding why a
constraint exists means archaeology across the whole history.

**Maintain one long design document.** A single document is continuously
edited, so it always describes the present and never the reasoning. Rejected
alternatives are exactly the content that gets edited away first.
