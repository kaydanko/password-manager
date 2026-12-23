# Rules for coding agents

[Documentation index](../README.md#documentation) |
[Architecture](ARCHITECTURE.md) |
[Threat model](THREAT_MODEL.md)

These rules apply to automated and human-assisted changes to Password manager.
Security-sensitive convenience shortcuts are not acceptable.

## Non-negotiable rules

1. Never invent a cryptographic construction. Use reviewed Go cryptography
   packages behind `internal/cryptography`, preserve the PMV1 algorithm IDs,
   and obtain salts, nonces, credential IDs, and generated passwords from
   `crypto/rand`. Generated passwords may take their seed from
   `entropy.Pool`, which reads `crypto/rand` for every seed
   ([ADR-0023](adr/0023-entropy-pool-over-system-csprng.md)).
2. Never use `math/rand`, timestamps, counters, UUID shortcuts, or predictable
   readers for secret generation. Clocks, counters, and sensor readings may
   be passed to `entropy.Pool.Mix` as a supplement and may reach a secret by
   no other path. Never combine entropy sources with XOR, and never let a
   source replace the `crypto/rand` read in `Pool.Seed`.
3. Never log or print master passwords, derived keys, plaintext vault JSON,
   credential fields, copied secrets, raw widgets, crash dumps containing
   secrets, or full low-level errors in the UI.
4. Never bypass `application.Service` from presentation code. UI code must not
   call storage or cryptography directly.
5. Never bypass `FileStore` for production vault writes. Preserve safe
   filenames, `os.Root` confinement, persistent root locking, revision CAS,
   backup-first ordering, and publication error semantics.
6. Never remove `.pm-root.lock`. Its stable inode is part of cooperative
   concurrency. Treat active same-UID namespace tampering as a documented
   residual risk, not as a solved problem.
7. Never convert `ErrPartialPublication` into success and never treat
   `ErrDurabilityUncertain` as an uncommitted primary. The states have opposite
   authority implications.
8. Never weaken PMV1 parsing limits, exact-length checks, authenticated-data
   coverage, generic authentication errors, or the 64 MiB plaintext ceiling
   without an explicit format/security review.
9. Never claim complete memory erasure. Go strings and framework/runtime
   copies cannot be reliably zeroized.
10. Never add sync, biometrics, browser integration, recovery, telemetry, or
    network access without updating architecture and threat boundaries first.
11. Never add public-key cryptography that a quantum computer breaks on its
    own. New key establishment uses a hybrid ML-KEM-768 + X25519 KEM (HPKE
    `MLKEM768X25519`, also called X-Wing); new signatures pair Ed25519 with
    ML-DSA-65 and require both to verify. Data protected by a password or a
    stored key stays symmetric (Argon2id, XChaCha20-Poly1305); do not add a
    post-quantum layer where no public key exists. Every exception needs an
    ADR and an entry in `quantumVulnerableAllowlist` in
    `tests/architecture_test.go`, which fails the build otherwise. Product
    text may claim only what [SECURITY.md](SECURITY.md#quantum-computers-and-ai-assisted-guessing)
    lists.

## Change workflow

Before editing security or persistence behavior:

1. read [VAULT_FORMAT.md](VAULT_FORMAT.md),
   [THREAT_MODEL.md](THREAT_MODEL.md), and the related implementation/tests;
2. identify the layer that owns the behavior and keep changes inside that
   boundary;
3. add failure-path tests before or with the implementation;
4. preserve synthetic fixtures and never use a real user vault in tests;
5. update documentation in the same change when behavior or guarantees move.

Dependency upgrades must use a compatible released version, run `go mod tidy`
and `go mod verify`, and be followed by the full tests, analyzer, vulnerability
scan, fuzz smoke, and native build. Do not suppress a reachable advisory.
Standard-library advisories require a patched Go toolchain.

## Required review gates

Run from the repository root:

```sh
gofmt -w .
go mod tidy
go mod verify
go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
staticcheck ./...
govulncheck ./...
go test ./internal/storage -run='^$' -fuzz='^FuzzParseContainer$' -fuzztime=2s
go test ./internal/storage -run='^$' -fuzz='^FuzzOpen$' -fuzztime=2s
go build ./cmd/password-manager
```

Also verify that `go mod tidy` leaves no diff, Markdown links resolve, and
native or core cross-build jobs still cover every changed platform file.

For storage or cryptography changes, review:

- wrong-password and tampering error indistinguishability;
- attacker-controlled allocation and KDF work bounds;
- nonce and salt freshness;
- key/session clearing on every failure and lifecycle path;
- stale writer, partial publication, and durability-uncertain behavior;
- PMV1 golden fixture compatibility and both fuzz targets.

For UI changes, review:

- secret widgets register centralized ownership;
- background, lock, and shutdown invalidate stale jobs;
- user-facing errors remain stable and secret-free;
- clipboard writes retain conditional clearing;
- immediate-save failure either rolls back or adopts committed state.

No release is ready while a required gate fails. Record the exact toolchain
and residual vulnerability results rather than claiming a clean scan from a
different environment.
