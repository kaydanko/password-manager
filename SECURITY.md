# Security model

## Vault contents and format

PMV1 encrypts the complete JSON vault with XChaCha20-Poly1305. Its
authenticated header includes the format version, Argon2id parameters, salt,
nonce, and ciphertext length. Files with a future PMV1 version return
`storage.ErrUnsupportedVersion`; malformed or older non-current encodings
return `storage.ErrInvalidFormat`. A structurally valid container can represent
at most 64 MiB of plaintext, and file size is checked before allocation.

After authentication, the application separately validates the JSON schema,
version, unique credential IDs, required fields, and timestamp ordering. A
future JSON vault version returns `application.ErrUnsupportedVaultVersion`.
Credential mutations are applied to a candidate snapshot and size-checked
before they replace live state, so a rejected mutation cannot leave an
unsaveable dirty vault.

## Filesystem publication and concurrency

`FileStore` confines operations to one opened `os.Root`, rejects paths,
symlinks, non-regular files, reserved internal names, and unsafe portable
filenames. All operations beneath a vault root use the same persistent,
reserved `.pm-root.lock` file, so filesystem case or Unicode normalization
aliases cannot select different locks. The lock is intentionally never
removed: removing its pathname could let concurrent processes lock different
inodes.

Supported Unix targets use `flock(LOCK_EX)` and Windows uses `LockFileEx` over
byte zero for each complete file-store operation, including the whole
reload/CAS/backup/primary transaction. Other targets fail closed when root
locking is unavailable. Revisions are SHA-256
fingerprints of encrypted container bytes. They are concurrency tokens, not
secret-derived password verifiers. A mismatched revision fails before
publication with `storage.ErrConcurrentModification`.

On platforms that enforce POSIX modes, the supported deployment is a private
vault root with mode `0700`. The concurrency guarantee covers cooperative
same-user processes that use `FileStore` and honor `.pm-root.lock`. Active
namespace tampering by another same-UID process or by root is outside the
threat model: such a process can unlink or replace `.pm-root.lock` during an
operation, causing cooperating processes to lock different inodes and
potentially operate concurrently. The post-open identity check detects
replacement before the protected operation begins, but it cannot prevent
split-brain if the lock pathname is replaced after that check.

Temporary ciphertext is written with exclusive creation, set to mode `0600`,
fully written, synced, closed, and only then published. The vault directory is
mode `0700` on platforms that enforce POSIX modes. Atomic replacement is
performed relative to the opened `os.Root`, including on Windows, so renaming
or rebinding the original root pathname does not redirect publication.

On supported Unix filesystems, the implementation also syncs the directory
after publication. Some filesystems can reject or ignore directory sync; the
known unsupported errors are treated as unavailable platform functionality.
Windows provides atomic visibility through the handle-relative rename, but the
current Go API does not expose a directory flush guarantee. Consequently,
atomic visibility and crash durability are distinct guarantees.

## Publication errors

- An ordinary write error means the requested primary was not published.
- `storage.ErrPartialPublication` means a backup name changed but the primary
  did not. The existing primary and its password session remain authoritative.
- `storage.ErrDurabilityUncertain` means the new primary was published and its
  returned revision is authoritative, but a later durability step failed.

Callers should surface durability warnings to users even though the application
reconciles its revision and key session to the visible primary.

## Permissions and ACLs

New and existing vault-root directories are narrowed to POSIX mode `0700`;
temporary files and lock files use `0600`. Those mode bits do not establish a
private Windows DACL. This project does not currently rewrite Windows ACLs:
doing that safely requires a verified account/SID inheritance policy and must
not silently replace administrator or recovery ACEs. Deployments on Windows
must place the vault root in a user-private directory with an appropriate
inherited DACL.

## In-memory secret erasure

Derived keys, byte-slice plaintext buffers, and session salts are overwritten
on clear where the code owns their mutable backing memory. Go does not provide
a general guarantee that secrets stored in `string` values can be zeroized:
strings are immutable, assignments and JSON processing may create copies, and
the runtime may retain old allocations. Credential fields currently use
`string`, so `Lock` clears references but cannot promise physical erasure of
every password copy. The same limitation applies to caller-owned password
buffers; callers should overwrite mutable `[]byte` inputs after use when their
threat model requires it.
