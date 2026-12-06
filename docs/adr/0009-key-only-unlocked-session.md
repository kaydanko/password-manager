# ADR-0009: Keep a derived key, never the master password

## Status

Accepted

## Context

An unlocked vault has to re-encrypt on every save, which requires the key. The
naive way to make that possible is to keep the master password in memory for
the duration of the session and re-derive on demand.

That choice is worse than it looks. The master password is the user's most
valuable secret, it is frequently reused across services in practice, and
unlike a derived key it is directly usable by an attacker elsewhere. Anything
that can read process memory — a crash dump written to disk, a core file
collected by the OS, a swap page, a debugger attached by same-user malware —
gets a credential that unlocks not just this vault but potentially the user's
other accounts.

Re-deriving on every save would also mean paying the full Argon2id cost
(64 MiB, three passes) on each keystroke-triggered autosave, which is
unacceptable.

## Decision

An unlocked session holds only the 32-byte derived key and the salt it came
from. The master password is never stored in a field, a struct, or a closure.

Concretely:

- `Create` and `Open` take the password as a `[]byte` parameter, derive the
  key, and never retain the parameter.
- The session exposes `Seal` and `Open` operations; callers cannot extract the
  key.
- `Lock` clears the derived key and salt by overwriting the mutable backing
  memory, clears decrypted credentials, clears the clipboard, and removes
  presented secrets from the UI.
- `ChangeMasterPassword` derives a *new* session from the new password,
  persists successfully under it, and only then clears and replaces the old
  session — so a failed write leaves the old session fully usable rather than
  locking the user out.

## Consequences

A memory disclosure yields a key scoped to one vault rather than a password the
user may have reused. Rotating after such an exposure means changing one master
password, not auditing every account.

Saves are fast, because the expensive derivation happens once per unlock rather
than once per write.

The trade is that the derived key is long-lived in memory while unlocked, which
is precisely why aggressive auto-lock exists: on inactivity, on the app leaving
the foreground, on user command, and on shutdown. The key's lifetime is bounded
by the lock policy rather than by the session.

A hard, honest limitation: Go strings cannot be reliably zeroized. Strings are
immutable, assignment and JSON processing copy them freely, and the runtime may
retain old allocations. Credential fields are `string`, so `Lock` clears
*references* but cannot promise physical erasure of every plaintext copy. Keys,
salts, and plaintext byte buffers are `[]byte` and *are* overwritten where the
code owns the backing memory. This asymmetry is documented rather than papered
over, and the alternative — routing every credential field through manually
managed byte slices — was judged to add more error surface than it removes.

## Alternatives considered

**Keep the master password and re-derive per save.** Rejected on both exposure
(the most valuable secret, long-lived) and cost (full Argon2id per save).

**Store the derived key in the OS keychain for the session.** Moves the secret
into a service designed to protect it, but the key must be in process memory to
be used anyway, so the exposure window is not actually removed — only made
harder to reason about. Keychain storage is planned for biometric unlock, where
it protects a *separate* fast-unlock key, never the master password.

**Encrypt the key in memory with a second key held elsewhere.** Obfuscation:
both values live in the same address space, so anything that reads one reads
the other.

**Use `mlock`/`VirtualLock` to keep key pages out of swap.** Genuinely useful
and worth revisiting. Not adopted in v0.1 because it is platform-specific,
often requires elevated limits, and interacts poorly with Go's moving garbage
collector — a partial implementation would imply a guarantee the system does
not actually provide.
