# ADR-0007: PMV1 versioned container with an authenticated header

## Status

Accepted

## Context

To decrypt a vault we must first know how it was encrypted: which KDF, which
costs, which salt, which nonce. That information cannot itself be encrypted,
because it is required before any key exists. So every vault file has a public
header, and the header is attacker-controlled input in the threat model.

Two risks follow. First, a parser that trusts the header can be driven into
huge allocations or panics by a crafted file. Second, a header that is public
but *unauthenticated* can be modified: an attacker could rewrite the Argon2
cost parameters down to trivial values, and a naive implementation would
happily derive a weak key and decrypt.

The format also has to be able to change. A password manager that cannot
evolve its container without orphaning existing vaults is a trap.

## Decision

We define PMV1: a fixed 24-byte header, followed by the salt, the nonce, and
the ciphertext with its AEAD tag.

```text
PMV1
├── magic "PMV1"        (4 bytes)
├── format version      (1 byte, must be 1)
├── KDF id              (1 byte, 1 = Argon2id v1.3)
├── cipher id           (1 byte, 1 = XChaCha20-Poly1305)
├── flags               (1 byte, must be 0)
├── Argon2 memory KiB   (4 bytes, big-endian)
├── Argon2 iterations   (4 bytes, big-endian)
├── Argon2 parallelism  (1 byte)
├── salt length         (1 byte)
├── key length          (1 byte, must be 32)
├── nonce length        (1 byte, must be 24)
└── ciphertext length   (4 bytes, big-endian)

AAD       = header || salt || nonce
container = AAD || ciphertext_and_tag
```

Three rules make it safe:

1. **The whole public prefix is authenticated.** The AAD span is every byte
   from offset 0 through the end of the nonce. The header is public but not
   malleable: a downgrade of the Argon2 costs fails authentication.

2. **The parser validates before it allocates.** Magic, version, algorithm
   ids, flags, and every length are checked against fixed bounds, and total
   file size must equal `24 + salt_length + 24 + ciphertext_length` exactly,
   which rejects both truncation and trailing bytes. `FileStore.Load` rejects
   an empty file and anything larger than the maximum structurally valid
   container *before* reading it into memory.

3. **A newer version is distinguishable from corruption.** A format version
   greater than 1 returns `ErrUnsupportedVersion`; anything else malformed
   returns `ErrInvalidFormat`. A future vault must produce "this file is
   newer than this app", never "this file is damaged".

The parser is covered by two fuzz targets, `FuzzParseContainer` and `FuzzOpen`,
which must not panic on arbitrary input.

## Consequences

The format is self-describing and forward-compatible: Argon2 costs can be
raised per vault without a version bump, because they travel in the
authenticated header.

Version 1 byte layout is frozen. Any change to the meaning of existing bytes
requires a new format version, new compatibility tests, and a migration path.
The bytes must never be reinterpreted in place.

To keep that promise honest, a golden fixture test opens a container assembled
by a standalone program rather than by the current `Seal` path. A plain
round-trip test would stay green if the encoder and decoder changed
incompatibly together; the fixture would not.

Authenticating the header costs nothing at runtime, but it means the header
cannot be edited by tools. Recovering from a corrupted header is not possible
by hand, which is the intended trade.

## Alternatives considered

**Encrypt everything, including parameters.** Impossible: the KDF parameters
are needed to derive the key that would decrypt them.

**A public but unauthenticated header.** Simpler, and what a first
implementation usually does. Rejected because it permits a silent KDF
downgrade, which defeats [ADR-0005](0005-argon2id-key-derivation.md) entirely.

**JSON or TOML header with a binary body.** Human-inspectable, but text parsers
have a much larger and less predictable input surface, and defining an exact,
canonical authenticated byte span over a text encoding is error-prone.

**A general-purpose container such as age or PGP.** Both are well reviewed. Age
was the closest call; it was rejected because the vault needs per-file Argon2
parameters chosen by this application and a format the project can version
deliberately, rather than inheriting an envelope designed for a different
threat model.

**Version by file extension.** Fragile and forgeable; the version belongs
inside the authenticated bytes.
