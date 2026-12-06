# ADR-0014: Exclude the window from screen capture

## Status

Accepted

## Context

The most likely way a Password manager user loses a credential is not
cryptographic. It is sharing their screen in a call, starting a stream, or
taking a screenshot for a bug report, with the vault open.

Encryption does not help here. The secrets are legitimately rendered on screen
for the person using them, and the capture pipeline copies whatever the
compositor draws. Auto-lock reduces the window of exposure but does not close
it: the dangerous moment is precisely when the user is actively reading a
password.

Both desktop platforms provide a compositor-level opt-out, enforced by the OS
rather than by the capturing application choosing to cooperate:

- macOS: `NSWindow.sharingType = NSWindowSharingNone`
- Windows: `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`

Neither was in use. The threat model listed screen capture as unmitigated.

## Decision

The application window is excluded from screen capture by default, and the user
can turn the exclusion off deliberately.

- `internal/platform/screenguard` is a platform leaf that operates on a raw
  native window handle. It does not import the UI toolkit, so the dependency
  rule and `TestUIFrameworkIsConfinedToPresentation` still hold.
- The handle comes from Fyne's `driver.NativeWindow.RunNative`, which yields
  `MacWindowContext.NSWindow` or `WindowsWindowContext.HWND`.
- `Protected` reads the state back from the OS instead of returning a cached
  flag, so the settings screen cannot report protection that never applied.
- Default is on. Someone who screen-shares by accident loses credentials;
  someone who wants to demo the app can switch it off. That is the safer
  direction in which to be wrong.
- On macOS every call is marshalled to the main thread, because AppKit
  requires window property changes there and Fyne may call from a goroutine.

## Consequences

The realistic everyday risk — a vault visible in a Zoom share, a recording, or
a screenshot pasted into a ticket — is addressed at the OS level.

The settings screen states the limits rather than implying blanket protection.
This is deliberate: a security feature that overstates itself teaches users to
take risks they would otherwise avoid. Specifically, it does not stop:

- a camera pointed at the display;
- accessibility APIs, which read the UI tree rather than the framebuffer;
- a keylogger capturing the master password as it is typed;
- malware running as the same user, which can read this process's memory,
  where decrypted credentials necessarily live while the vault is unlocked.

Linux gets nothing. X11 has no per-window capture opt-out — any client that can
connect to the display can read any window — and Wayland's screencast portal
negotiates at surface or output level with no application-controlled exclusion.
`Unsupported` is returned and the UI says so plainly, rather than silently
hiding the option and leaving the user to assume they are protected.

On Windows, `WDA_EXCLUDEFROMCAPTURE` requires Windows 10 version 2004 or newer.
Older builds fail the call; `Available` probes the export but the authoritative
signal is whether `Protect` succeeds.

## Alternatives considered

**Do nothing and rely on auto-lock.** Auto-lock helps only when the user is
away, and the exposure happens while they are actively using the vault.

**`WDA_MONITOR` on Windows.** The older affinity value renders the window black
in captures instead of removing it. It leaks the window's existence and
geometry, and historically interfered with compositing. `WDA_EXCLUDEFROMCAPTURE`
is the correct modern value.

**Mask secrets whenever the app detects screen sharing.** Detection is
unreliable and racy: by the time a share is detected the frame may already have
been captured. Compositor-level exclusion has no such race.

**Blur or hide the window on focus loss.** Annoying in ordinary use — users
alt-tab constantly — and it does not help when the vault window is the one
being shared.
