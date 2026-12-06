# ADR-0002: Go and Fyne for one multiplatform codebase

## Status

Accepted

## Context

The product target is one password manager that eventually runs on macOS,
Windows, Linux, Android, and iOS, with the security-critical logic written once
rather than reimplemented per platform. Reimplementing cryptography or the
vault format per platform would multiply the number of places a subtle bug can
hide, and divergence between implementations is itself a vulnerability class.

Go was chosen for the core: it has a strong standard-library cryptographic
surface, `crypto/rand` as a first-class CSPRNG, memory safety without a runtime
VM, reproducible static builds, and first-class fuzzing and race detection in
the standard toolchain.

The open question was the user interface. The constraint that decided it is
mobile: Android and iOS are in scope.

## Decision

We build the entire application in Go and use Fyne as the user-interface
toolkit.

Fyne compiles to all five target platforms from one Go codebase, which keeps
the interface in the same language and build system as the core rather than
introducing a second toolchain.

## Consequences

There is one language, one dependency graph, one test command, and one CI
matrix. A developer can follow a credential from a text field to the AEAD seal
without changing languages.

Fyne draws its own widgets rather than binding native controls, so the
application does not inherit each platform's native look and accessibility
behavior. This is the main cost of the decision and it is real: on macOS the
result is a well-behaved window that is visibly not an AppKit application.

Fyne's desktop driver requires CGO and native OpenGL/windowing libraries.
Cross-compiling the GUI therefore needs a target C toolchain, which complicates
release engineering. The core packages remain pure Go and cross-compile
normally, and CI exercises that separation explicitly.

The toolkit is a smaller ecosystem than the alternatives, so some widgets must
be composed by hand rather than taken off the shelf.

## Alternatives considered

**Wails.** The strongest desktop option: it pairs a Go backend with a web
frontend and produces good-looking native-feeling applications. It was rejected
on exactly one requirement — it targets desktop, so Android and iOS would need
a second UI stack and a second way to reach the Go core. Had mobile been out of
scope, Wails would likely have won.

**Electron or Tauri with a Go sidecar.** Both give excellent UI capability, but
they split the product into two languages and require shipping the core as a
subprocess or library with an IPC boundary. That boundary is new attack surface
in an application whose entire job is to not leak plaintext.

**Native UI per platform (SwiftUI, WinUI, Kotlin/Compose) over a shared Go
core via gomobile/c-shared.** This produces the best user experience per
platform and is the right answer for a mature product. It was rejected for
v0.1 because it multiplies the interface work by five before a single security
property has been validated, and the plan explicitly sequences desktop first.

**Gio.** Comparable multiplatform reach and a pure-Go immediate-mode design.
Rejected as a matter of maturity of the widget set and documentation for a
form-heavy, dialog-heavy application; the decision is close enough that it
would deserve revisiting if Fyne's layout constraints become limiting.
