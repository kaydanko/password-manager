# ADR-0005: Argon2id for master-password key derivation

## Status

Accepted

## Context

The master password is the only secret the user supplies, and it is the single
point of failure for the whole vault. A stolen vault file is an offline
attack target: the attacker has unlimited attempts, purpose-built hardware, and
no rate limiting we can impose. The key derivation function is the only thing
that makes that attack expensive.

The vault file must also be portable. Its KDF parameters travel with it, so a
file sealed on a powerful desktop has to open on whatever device the user has
next — including, eventually, a low-memory phone. Parameters chosen without
bounds are a denial-of-service vector against our own users: a container
claiming 8 GiB of Argon2 memory would be terminated by the OS on mobile.

## Decision

We derive the vault key with Argon2id (`golang.org/x/crypto/argon2`), pinned to
Argon2 version 1.3 by a compile-time assertion, producing a 256-bit key.

The desktop profile for newly sealed vaults is:

| Parameter | Value |
| --- | --- |
| Memory | 65,536 KiB (64 MiB) |
| Iterations | 3 |
| Parallelism | 4 |
| Salt | 16 bytes from `crypto/rand` |
| Key length | 32 bytes |

Parameters read from a file are accepted only inside these bounds:

| Parameter | Accepted range |
| --- | --- |
| Memory | 19,456 – 262,144 KiB |
| Iterations | 2 – 6 |
| Parallelism | 1 – 16 |
| Salt | 16 – 64 bytes |
| Key length | exactly 32 bytes |
| Memory × iterations | at most 786,432 KiB-iterations |

The lower bounds reject vaults weakened below the RFC 9106 second recommended
configuration. The upper bounds and the combined work cap reject a container
crafted to exhaust memory or CPU on open. Parameters are stored in the header
and authenticated as associated data, so they cannot be downgraded without
failing authentication (see
[ADR-0007](0007-pmv1-authenticated-container.md)).

## Consequences

Offline guessing costs an attacker 64 MiB of memory and three passes per
candidate, which defeats the commodity GPU and ASIC advantage that makes
fast-hash cracking cheap.

Unlocking takes noticeable time on modest hardware. That latency is the
feature, and the UI treats unlock as an asynchronous operation rather than
pretending it is instant.

The bounds mean a vault sealed by a future high-cost profile will be rejected
by this version rather than opened slowly. That is a deliberate trade: a
predictable, explainable refusal is better than an unbounded allocation.

The bounds are also a compatibility commitment. Widening them is
backward-compatible; narrowing them can orphan existing vaults and therefore
requires a format version bump and a migration.

Per-device KDF calibration, which the product plan anticipates for mobile, is
not implemented. New vaults use the fixed desktop profile. The parameter
plumbing is per-vault and already persisted, so calibration can be added
without a format change.

## Consequences for reviewers

`argon2.IDKey` is called with the master-password bytes, the stored salt, and
the stored costs. There is no pepper, no key stretching layered on top, and no
second derivation step. Any proposal to add one must explain what it defends
against that Argon2id does not.

## Alternatives considered

**PBKDF2-HMAC-SHA256.** Widely available and FIPS-friendly, but it is
memory-cheap, so GPU and ASIC attackers get a large advantage per dollar.
Rejected because memory hardness is the property that matters here.

**scrypt.** Genuinely memory-hard and a reasonable choice. Rejected because
Argon2id is the current recommendation (RFC 9106), and it combines side-channel
resistance for the first pass with data-dependent hardness afterwards.

**bcrypt.** Designed for server-side password storage with a 72-byte input
limit and modest, fixed memory use. Wrong tool for deriving a file encryption
key.

**Argon2i or Argon2d.** Argon2i is weaker against time-memory trade-offs;
Argon2d lacks side-channel resistance. Argon2id is the hybrid that RFC 9106
recommends by default.
