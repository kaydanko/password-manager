// Package buildinfo exposes the identity of the running build.
//
// Values are injected at link time by the packaging scripts with
// -ldflags "-X passwordmanager/internal/buildinfo.version=...". When they are
// absent — a plain `go build` or `go run` — the package falls back to the
// module's embedded VCS stamp, so a development build still reports something
// truthful rather than an empty string.
//
// This package is a leaf: it imports nothing internal, so any layer may use it
// without affecting the dependency rule.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

// Injected at link time. Do not read these directly; use the accessors, which
// apply the development fallbacks.
var (
	version   = ""
	commit    = ""
	buildDate = ""
)

const developmentVersion = "0.0.0-dev"

// Version returns the semantic version of this build, or a development
// placeholder when the binary was not produced by a packaging script.
func Version() string {
	if version != "" {
		return version
	}
	return developmentVersion
}

// Commit returns the short VCS revision this build came from, or "unknown".
//
// For an unstamped build it reads Go's embedded VCS information, which `go
// build` records automatically inside a git work tree.
func Commit() string {
	if commit != "" {
		return commit
	}
	revision, modified := vcsStamp()
	if revision == "" {
		return "unknown"
	}
	if modified {
		return revision + "-dirty"
	}
	return revision
}

// BuildDate returns the RFC 3339 build timestamp, or "unknown".
func BuildDate() string {
	if buildDate != "" {
		return buildDate
	}
	if _, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range buildSettings() {
			if setting.Key == "vcs.time" {
				return setting.Value
			}
		}
	}
	return "unknown"
}

// Summary is a single human-readable line for an about box or log banner.
func Summary() string {
	var builder strings.Builder
	builder.WriteString("Password manager ")
	builder.WriteString(Version())
	builder.WriteString(" (")
	builder.WriteString(Commit())
	builder.WriteString(")")
	return builder.String()
}

func vcsStamp() (revision string, modified bool) {
	for _, setting := range buildSettings() {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
			if len(revision) > 12 {
				revision = revision[:12]
			}
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	return revision, modified
}

func buildSettings() []debug.BuildSetting {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return info.Settings
}
