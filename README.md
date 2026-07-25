# Password Manager

A cross-platform password manager whose reusable core is written in Go.

Current scope:

- platform-independent domain models;
- a cryptographically secure password generator;
- an authenticated, versioned PMV1 vault container using Argon2id v1.3 and
  XChaCha20-Poly1305;
- atomic PMV1 file persistence with a previous-ciphertext backup;
- a key-only unlocked session and application service for vault lifecycle,
  credential CRUD, search, and master-password changes;
- no UI yet.

## Persistence semantics

Creating a vault immediately persists its empty encrypted state. Credential
adds, updates, and deletes are in-memory changes until the caller explicitly
invokes `Save`. A dirty vault refuses `Lock` with `ErrUnsavedChanges`; callers
must either save it or explicitly call `DiscardAndLock`.

Each open vault carries an opaque SHA-256 revision of its exact ciphertext.
All file-store operations take one persistent, root-scoped operating-system
file lock. Writes reload the primary and compare its revision before
publishing. A stale writer receives `storage.ErrConcurrentModification` and
keeps its in-memory state dirty. For cooperative `FileStore` clients, the lock
name does not depend on a vault filename, so case or Unicode spelling aliases
cannot select different locks. Active same-user/root lock-path tampering is
outside the threat model described in [SECURITY.md](SECURITY.md). There is no
process-global lock registry.

Saving first publishes the previous valid ciphertext as
`<vault name>.backup`, then atomically replaces the primary file. Errors before
publication leave the primary unchanged. `storage.ErrPartialPublication`
means the backup was published but the primary was not.
`storage.ErrDurabilityUncertain` means the requested primary is already
visible and its returned revision is committed, but the final durability step
failed.

Changing the master password seals the vault twice with fresh nonces under the
new session, then publishes those independent ciphertexts as backup and
primary. After a successful change, neither file opens with the old password.
If only the backup is published, the service keeps the old session because the
old primary remains authoritative. If the primary is published but final
durability reports an error, the service adopts the new session and revision.

See [SECURITY.md](SECURITY.md) for the filesystem threat model, platform
guarantees, size limits, and memory-erasure limitations.

## Development

```sh
go test ./...
go vet ./...
go build ./cmd/password-manager
```
