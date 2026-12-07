# ADR-0012: Ship an ad-hoc signed macOS installer

## Status

Accepted. The decision not to publish a download link is superseded by
[ADR-0022](0022-publish-signed-release-downloads.md): releases are published
with signed checksums. The installer build and ad-hoc signature below still
apply.

## Context

A password manager that users must build from source is not a product. The
macOS deliverable has to be a `.dmg` containing a `.app` that installs by drag
and drop.

Distributing a macOS application that opens without friction requires an Apple
Developer ID certificate (a paid annual membership) and notarization, where the
app is uploaded to Apple, scanned, and issued a stapled ticket. Neither is
available to this project.

The consequence is specific and worth stating precisely, because it is
routinely misdiagnosed. macOS attaches a `com.apple.quarantine` attribute to
files that arrive from the network or from another machine. Gatekeeper refuses
a quarantined application that lacks a Developer ID signature and notarization
ticket, and reports that the application "is damaged and can't be opened" —
wording that suggests file corruption when the actual cause is a missing
signature.

## Decision

We build and ship an ad-hoc signed, un-notarized installer, and we do not
publish a download link.

`build/darwin/package.sh` produces:

- a universal binary (`arm64` + `x86_64`) joined with `lipo`, so the app runs
  natively on both Apple Silicon and Intel;
- an `.app` bundle packaged by a pinned Fyne CLI, with corrected
  `LSApplicationCategoryType` and `LSMinimumSystemVersion` metadata;
- a full ad-hoc signature (`codesign --sign -`) over the whole bundle, applied
  *after* packaging so that `Info.plist` and resources are actually sealed —
  the Go linker's default stub leaves the identifier as `a.out`, the plist
  unbound, and resources unsealed;
- a compressed `.dmg` with an `/Applications` symlink as the drop target.

The documented installation path is to build locally, because a locally built
DMG is not quarantined and opens with no friction at all. Copying a build
between machines requires clearing the attribute explicitly, which the how-to
guide documents together with the reason.

## Consequences

Users who build locally get a normal drag-to-install experience with a
correctly signed, correctly identified, universal application.

Users who receive a copy hit the "damaged" dialog and need either
right-click → Open or `xattr -d com.apple.quarantine`. This is a genuine
distribution limitation, not a workaround for a defect, and the documentation
says so plainly rather than presenting the `xattr` command as a routine step.

The ad-hoc signature still buys real properties: a stable bundle identifier,
sealed resources so tampering with the bundle is detectable, and a valid
signature for the hardened runtime. It does not establish *who* built it, which
is exactly what notarization would add.

Packaging is reproducible in the sense that matters for review — the script
restores `FyneApp.toml`, which the Fyne CLI rewrites to bump the build number,
so a successful run leaves no working-tree diff, and CI asserts that. The DMG
itself is not byte-reproducible, because the disk image format embeds
timestamps.

One non-obvious consequence is recorded in the script: because we hand `fyne
package` a prebuilt universal binary rather than letting it build, we must
apply the build tags it would have applied. `migrated_fynedo` in particular is
derived from `[Migrations] fyneDo` in `FyneApp.toml`, and a release build skips
the runtime metadata fallback — so omitting the tag makes the packaged app log
a threading-model warning on every launch while `go run` stays silent.

## Alternatives considered

**Buy a Developer ID and notarize.** The correct answer for a shipping product
and the obvious upgrade path. Blocked on a paid Apple membership, which is an
ownership decision rather than a technical one. Adopting it later changes only
the signing step and removes the quarantine caveat.

**Distribute an unsigned `.zip` of the `.app`.** Strictly worse: same
Gatekeeper outcome, no sealed resources, no tamper detection, and no
install affordance.

**Ship through Homebrew Cask.** Good discoverability and a natural fit for a
developer audience, and Homebrew removes the quarantine attribute on install.
It still requires a hosted, versioned artifact to point at, so it is a
distribution channel to add after signing rather than a substitute for it.

**Mac App Store.** Would solve signing and distribution together, at the cost
of the same paid membership plus sandbox entitlements review — a
disproportionate constraint for a local-first tool that deliberately has no
network access.

**Arm64-only build.** Smaller and simpler. Rejected because `lipo` makes
universal support nearly free and Intel Macs remain in wide use.
