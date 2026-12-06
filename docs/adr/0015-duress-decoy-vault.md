# ADR-0015: Use a separately encrypted vault for duress unlock

## Status

Accepted

## Context

A person forced to unlock the application needs a password that reveals
believable data without revealing the real credentials. A static mock screen is
not enough: the entries must survive restart and ordinary add, edit, and delete
actions or the deception is easy to expose.

The primary PMV1 plaintext schema has no duress metadata and deliberately uses
strict JSON decoding. Fyne preferences are non-secret. The application also
never stores a master password or password verifier, so there is no safe
existing value that can be compared before key derivation.

## Decision

Provision duress access as a second complete PMV1 container under a neutral
secondary filename. It has an independent Argon2id salt, key session,
credentials, revision, and encrypted previous-revision backup.

The controller creates a coherent synthetic profile with the existing
`PasswordGenerator`. The application assigns cryptographically random IDs and
historical timestamps, validates the whole vault, seals it once, and publishes
it through `VaultStorage.Create`. Provisioning never adopts or mutates the
currently open primary state.

When the secondary container exists, password unlock authenticates both
containers before choosing the primary on primary success or the secondary on
secondary-only success. The UI sees the same success path and the same generic
authentication failure in either case. The selected container becomes the
ordinary active vault, so existing CRUD, health, save, rollback, and backup
code persists user edits without a parallel implementation.

The application exposes a narrow active-session query to presentation solely
so Security & Backup can omit the duress-setup card inside the secondary vault.
No placeholder is rendered, and the main vault content receives no decoy
marker.

Primary and duress passwords may not collide, including after a later password
change. Biometric key export is refused while the secondary vault is active,
because the single platform enrollment identity belongs to the primary vault.
An explicit start-over reset removes both containers.

## Consequences

The decoy is a real encrypted vault with durable editable content, while PMV1,
plaintext JSON v1, storage locking, and application/UI boundaries remain
unchanged. No password, verifier, or fake credential is written outside an
encrypted container.

Normal password unlock performs two Argon2 derivations once duress access is
configured. This intentionally avoids a simple one-versus-two-derivation timing
signal between primary and duress success, at the cost of additional unlock
latency.

This is believable presentation, not filesystem-level plausible deniability.
The secondary file, its backup, size, and timestamps are observable to anyone
who can inspect the application directory. A hostile OS, debugger, or same-user
malware remains outside the threat model.

## Alternatives considered

**Render fake rows without a second vault.** Rejected because edits and restart
behavior would not be durable, and every mutation path would need special-case
UI state.

**Store fake credentials or a password verifier in preferences.** Rejected
because preferences are plaintext, outside the authenticated vault, and
documented as non-secret.

**Embed duress fields in primary JSON v1.** Rejected because opening the primary
JSON already requires the primary password, and changing the strict schema
would require a new vault version and migration without solving unlock routing.

**Create a multi-recipient PMV1 container.** Potentially reduces filename
leakage, but requires a new cryptographic container format, compatibility and
migration design, and still cannot promise deniability against memory or
filesystem analysis. The independent-container design reuses reviewed
primitives and existing atomic persistence.
