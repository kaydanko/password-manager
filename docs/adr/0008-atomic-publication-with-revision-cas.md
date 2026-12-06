# ADR-0008: Atomic publication with revision CAS and a root lock

## Status

Accepted

## Context

The vault file is the user's only copy of data that cannot be regenerated. Two
failure modes must not be possible.

**A crash must not destroy the vault.** Writing ciphertext in place means a
power loss mid-write leaves a file that is neither the old vault nor the new
one, and is not decryptable.

**A second process must not silently discard the first one's changes.** Two
copies of the application, or one copy plus a sync client, can both hold a
vault open. Last-writer-wins loses credentials with no error and no trace.

An early implementation of this area passed its tests while still being wrong
in four ways: changing the master password left the backup readable under the
*old* password, two processes could overwrite each other, an error after
`rename` could leave the file and the in-memory key session disagreeing, and
`Lock` could silently discard unsaved edits. Tests that only exercise the happy
path do not find these.

## Decision

Every write is published through one protocol, executed while holding a single
OS-level lock:

```text
acquire root lock (flock LOCK_EX / LockFileEx)
        ↓
reload primary and compare revision   → mismatch: ErrConcurrentModification
        ↓
write temp file (O_EXCL, mode 0600), fsync, close
        ↓
publish previous ciphertext as <name>.backup
        ↓
atomic rename over primary (handle-relative to the opened os.Root)
        ↓
fsync directory where the platform supports it
        ↓
release lock
```

Supporting rules:

- **Revision is a SHA-256 fingerprint of the exact container bytes**, used as a
  compare-and-swap token. A stale writer fails *before* publishing and keeps
  its in-memory state dirty rather than losing it.
- **The lock is one persistent, reserved `.pm-root.lock` file for the whole
  vault root**, not a per-filename lock. On case-insensitive filesystems such
  as APFS, `Vault.pmv` and `vault.pmv` are the same file but would derive
  different lock names; a root-scoped lock closes that alias, and the Unicode
  normalization alias with it. The lock file is deliberately never deleted,
  because removing the pathname would let concurrent processes lock different
  inodes.
- **All operations are confined to an opened `os.Root`**, which rejects path
  traversal, symlinks, non-regular files, and reserved names, and keeps the
  rename handle-relative so rebinding the directory pathname cannot redirect
  publication.
- **Only ciphertext ever reaches the disk.** Serialization and encryption
  happen entirely in memory; no temporary file ever contains plaintext.
- **Changing the master password re-seals twice** under the new key with fresh
  nonces and publishes both backup and primary, so the old password opens
  neither file afterwards.

Partial-failure states are distinct, named errors rather than a generic write
error: `ErrPartialPublication` (backup published, primary not — the old primary
remains authoritative) and `ErrDurabilityUncertain` (the new primary is visible
and its revision is committed, but a later durability step failed).

## Consequences

A crash leaves either the old vault or the new one, never a torn file, and the
previous revision remains available as an encrypted backup.

Concurrent modification produces an explicit error and preserves the loser's
unsaved work, instead of silently discarding it.

Callers must handle three outcomes rather than "error or no error". That is
more demanding, but it is the honest shape of the problem: atomic visibility
and crash durability are genuinely different guarantees, and collapsing them
would mean lying in one direction or the other.

Two limitations are accepted and documented rather than hidden. On Windows the
current Go API exposes no directory flush, so atomic visibility is guaranteed
but crash durability is not, and the bundle inherits directory ACLs rather than
having them rewritten. And the concurrency guarantee covers *cooperative*
same-user processes: a process running as the same UID that deliberately
unlinks `.pm-root.lock` mid-operation can cause split-brain. The post-open
identity check detects replacement before the protected operation begins but
cannot prevent it afterwards. That boundary is stated in the threat model.

The backup is the previous revision, encrypted under the current password. It
is not a password-reset mechanism and is not a substitute for the user's own
backups.

## Alternatives considered

**Write in place.** One syscall, and the failure mode is unbounded data loss.

**Temp file plus rename without fsync.** Atomic in the directory namespace but
not durable: the rename can be visible while the file contents are not yet on
stable storage.

**Advisory lock file created and deleted per operation.** The standard
approach, and subtly broken: between two processes checking and creating, the
pathname can be unlinked and recreated, so each ends up holding a lock on a
different inode. A persistent lock file with `flock` avoids the race by never
letting the pathname change identity.

**Lock derived from the vault filename.** What the implementation did first.
Broken on case-insensitive and Unicode-normalizing filesystems, where two
spellings name one file but two locks.

**Timestamp or size as the concurrency token.** Both have insufficient
resolution and are trivially equal for different content. A content hash is
exact.

**SQLite with WAL.** Would provide durability and concurrency for free and is a
strong option for a future version. Rejected here because it introduces a CGO
dependency, and because the entire vault is encrypted as a single blob — the
database would hold exactly one row, so its query and transaction machinery
buys nothing that the publication protocol does not already provide.
