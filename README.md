# Ember Vault

A local-first desktop password manager written in Go with a Fyne interface.
Version 0.1 is desktop-only: it targets a keyboard-and-mouse window with a
safe minimum content size of 960×680. Mobile and responsive small-screen
layouts are not supported yet.

Current scope:

- a desktop create/unlock/lock flow with masked master-password fields;
- a searchable split credential list and detail view;
- credential add, edit, delete, username/password copy, and a configurable
  cryptographically secure password generator;
- security settings for master-password changes, inactivity locking, and
  clipboard clearing;
- platform-independent domain models;
- an authenticated, versioned PMV1 vault container using Argon2id v1.3 and
  XChaCha20-Poly1305;
- atomic PMV1 file persistence with a previous-ciphertext backup;
- a key-only unlocked session and application service for vault lifecycle,
  credential CRUD, search, and master-password changes;
- a custom dark “quiet security atelier” theme using only packaged Fyne
  resources.

The app has no account, network sync, browser extension, import/export, or
master-password recovery service in the current scope.

## Run the desktop app

```sh
go run ./cmd/password-manager
```

The first launch creates `vault.pmv` inside Fyne's private application storage
root. Later launches open the Unlock screen. The window provides these desktop
shortcuts:

- Command/Ctrl+N — add a credential;
- Command/Ctrl+F — focus search;
- Command/Ctrl+L — lock.

Copied secrets clear after the configured timeout only if the clipboard still
contains the value Ember Vault wrote. Replacing the clipboard yourself prevents
a late timer from erasing the replacement. The vault also locks after the
configured inactivity period and when Fyne reports that the app left the
foreground. Locking clears the clipboard and removes presented secrets from the
UI.

Master-password changes are available from **Security & backup** while the
vault is unlocked. A lost master password cannot be recovered.

Validation errors stay beside the relevant form and preserve the entered
password so it can be corrected. Operational failures are shown separately.

## Persistence semantics

Creating a vault immediately persists its empty encrypted state. The desktop
controller saves each credential add, update, and delete immediately. At the
application-service boundary, mutations remain in memory until `Save` is
called. A dirty vault refuses `Lock` with `ErrUnsavedChanges`; callers must
either save it or explicitly call `DiscardAndLock`.

If an immediate credential save fails before publication, the desktop
controller restores the last clean in-memory snapshot. The failed mutation is
not left as a pending dirty copy and can be retried from the still-open editor.
A durability-uncertain result is different: the requested primary is already
visible and the committed result remains in the UI.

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

The Security & backup screen shows the exact local backup path. The backup is
encrypted and normally represents the previous saved revision; it is not a
password-reset mechanism.

See [SECURITY.md](SECURITY.md) for the filesystem threat model, platform
guarantees, size limits, and memory-erasure limitations.

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
go build ./cmd/password-manager
```

For an isolated native GUI smoke test, use a fresh absolute QA directory. QA
mode uses a separate application ID and exits cleanly after the requested
duration:

```sh
qa_data_dir="$(mktemp -d)"
EMBER_VAULT_QA_DATA_DIR="$qa_data_dir" \
  EMBER_VAULT_QA_EXIT_AFTER=3s \
  go run ./cmd/password-manager
```

Fyne's desktop driver uses CGO and native graphics/windowing libraries. A
native macOS build works with the normal Go/Xcode command-line toolchain.
Cross-compiling the GUI requires the target C compiler and Fyne platform
toolchain; core non-UI packages remain ordinary Go packages and can be tested
or cross-built independently.

There is intentionally no custom application icon yet.
