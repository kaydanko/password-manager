# ADR-0010: Clear the clipboard only when we still own it

## Status

Accepted

## Context

Copying a password to the clipboard is how a password manager is actually used,
and the clipboard is a shared, unprotected, system-wide buffer that any process
can read. A password left there indefinitely is a standing leak, so it must be
cleared on a timer.

The obvious implementation — set a timer, clear the clipboard when it fires —
has a bug that is invisible in testing and infuriating in use. The user copies
a password, switches to another application, copies something entirely
different (a URL, a paragraph of text), and twenty seconds later the password
manager wipes *that*. The application has silently destroyed data it never
owned.

## Decision

When a secret is copied we record a SHA-256 digest of the value and start a
timer. When the timer fires, we read the current clipboard contents, hash them,
and clear only if the digest still matches what we wrote.

We keep the digest rather than the plaintext, so waiting to clear does not
require holding a second copy of the password in memory.

Additional rules:

- Every new copy invalidates the previous timer via a monotonic token, so
  overlapping copies cannot cause a stale timer to clear a newer value.
- The adapter depends on a local `Backend` interface (`Content`,
  `SetContent`) and injectable timing, not on the UI toolkit. Toolkit wiring
  lives in the composition root, which
  [ADR-0004](0004-executable-architecture-fitness-functions.md) enforces.
- `Clear` cancels pending expiry and wipes immediately; it is called on lock.
- `Close` cancels callbacks *without* touching the native backend, so it is
  safe to call from Fyne's stopped lifecycle hook, which runs after the
  windowing layer has already terminated.

## Consequences

The application never destroys clipboard content it did not put there. This is
the difference between a security feature the user tolerates and one they
disable.

The digest comparison is a best-effort ownership check, not a guarantee. If
another application coincidentally places the identical string on the
clipboard, we will clear it. For a randomly generated password that collision
is not a practical concern.

Clipboard history managers defeat the mitigation entirely: the value is copied
into a separate store the moment it is written, and clearing the live clipboard
does not reach it. This is outside the protection boundary and is documented in
the threat model rather than implied to be handled.

Reading the clipboard to compare requires touching a shared resource on a
timer, which must happen on the UI thread on some platforms — hence the
injectable dispatch.

## Alternatives considered

**Clear unconditionally on a timer.** Simplest, and destroys user data. This is
what most first implementations do.

**Never clear; rely on the user.** Leaves a password in a world-readable buffer
indefinitely.

**Store the plaintext to compare against later.** Removes the collision
concern, at the cost of holding a second plaintext copy of the password for the
whole timeout window — trading a certain memory exposure for an improbable
false match. The digest is strictly better.

**Use platform "sensitive"/"concealed" clipboard flags** (macOS
`org.nspasteboard.ConcealedType`, Windows `ExcludeClipboardContentFromMonitorProcessing`).
Genuinely valuable, since they ask clipboard managers not to record the value,
and complementary rather than alternative — they reduce exposure but do not
remove the need to clear. Not implemented in v0.1 because each requires
platform-specific code beneath the Fyne clipboard abstraction; this is the
clearest next improvement in this area.
