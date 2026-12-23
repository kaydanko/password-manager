// Package tests holds architecture fitness functions: executable tests that
// fail the build when the layering, dependency, or security rules described in
// docs/ARCHITECTURE.md are violated.
//
// These tests deliberately parse the source tree with go/parser instead of
// asking `go list` for package imports. `go list` resolves build constraints
// for the current GOOS/GOARCH, so on macOS it silently skips
// file_lock_windows.go and atomic_replace_windows.go. An architecture rule
// that only holds on the maintainer's operating system is not an architecture
// rule, so every .go file in the module is inspected regardless of its build
// tags.
package tests

import (
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const modulePath = "passwordmanager"

// layer describes one architectural layer and the internal packages it is
// allowed to depend on. Prefixes are matched most-specific-first.
type layer struct {
	// prefix is the module-relative package prefix, e.g. "internal/storage".
	prefix string
	// rationale explains the constraint in failure output.
	rationale string
	// allowed lists internal package prefixes this layer may import. An empty
	// list means the layer must not import any other internal package.
	allowed []string
}

// layers is the single source of truth for the dependency rule. Dependencies
// point inward only: UI and the composition root know about the core, and the
// core knows nothing about them.
var layers = []layer{
	{
		prefix: "internal/domain",
		rationale: "domain is the innermost layer: entities and state only, " +
			"with no knowledge of persistence, cryptography, or presentation",
		allowed: nil,
	},
	{
		prefix: "internal/cryptography",
		rationale: "cryptography is a self-contained primitive layer so it " +
			"can be reviewed and fuzzed in isolation",
		allowed: nil,
	},
	{
		prefix: "internal/generator",
		rationale: "the password generator is a pure function of its options " +
			"and a random stream; the entropy pool reaches it only through " +
			"the SeedSource interface",
		allowed: nil,
	},
	{
		prefix: "internal/entropy",
		rationale: "the entropy pool is a self-contained primitive over " +
			"crypto/rand and HMAC so it can be reviewed in isolation; " +
			"platform telemetry is injected, never imported",
		allowed: nil,
	},
	{
		prefix: "internal/passwordstrength",
		rationale: "the password-strength policy is a pure function of the " +
			"candidate password and the estimator's embedded dictionaries",
		allowed: nil,
	},
	{
		prefix: "internal/platform",
		rationale: "platform adapters are leaves: they wrap OS capabilities " +
			"and must not reach back into application logic",
		allowed: nil,
	},
	{
		prefix: "internal/buildinfo",
		rationale: "build identity is a leaf so any layer can report the " +
			"running version without creating a dependency",
		allowed: nil,
	},
	{
		prefix: "internal/storage",
		rationale: "storage composes cryptography to persist ciphertext, and " +
			"must not depend on application or presentation logic",
		allowed: []string{"internal/cryptography"},
	},
	{
		prefix: "internal/application",
		rationale: "application orchestrates the core; it must not import ui " +
			"or any platform adapter",
		allowed: []string{
			"internal/domain",
			"internal/cryptography",
			"internal/storage",
		},
	},
	{
		prefix: "internal/ui",
		rationale: "presentation must reach persistence and cryptography only " +
			"through application services, never directly",
		allowed: []string{
			"internal/application",
			"internal/domain",
			"internal/generator",
			"internal/passwordstrength",
			"internal/platform",
		},
	},
	{
		prefix: "cmd/password-manager",
		rationale: "the composition root is the one place allowed to know " +
			"every concrete implementation and wire them together",
		allowed: []string{"internal", "cmd/password-manager/internal"},
	},
	{
		prefix:    "build",
		rationale: "build tooling is standalone and must not import the app",
		allowed:   nil,
	},
	{
		prefix:    "tests",
		rationale: "architecture tests inspect source text, not app packages",
		allowed:   nil,
	},
}

// goFile is one parsed source file with its module-relative package path.
type goFile struct {
	// relPath is the module-relative file path, used in failure messages.
	relPath string
	// pkgPath is the module-relative package directory, e.g. "internal/ui".
	pkgPath string
	// imports holds every import path in the file, including test files.
	imports []string
}

// moduleRoot returns the repository root, which is the parent of tests/.
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("go.mod not found at %s: %v", root, err)
	}
	return root
}

// collectGoFiles parses every .go file in the module, ignoring build
// constraints so platform-specific sources are covered too.
func collectGoFiles(t *testing.T) []goFile {
	t.Helper()
	root := moduleRoot(t)
	fileSet := token.NewFileSet()
	var files []goFile

	skipDirectories := map[string]bool{
		".git": true, "dist": true, ".tools": true, "assets": true,
		"node_modules": true, "testdata": true,
	}

	walkErr := filepath.WalkDir(root, func(
		absolutePath string, entry fs.DirEntry, err error,
	) error {
		if err != nil {
			return err
		}
		relative, relErr := filepath.Rel(root, absolutePath)
		if relErr != nil {
			return relErr
		}
		if entry.IsDir() {
			if relative != "." && skipDirectories[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}

		parsed, parseErr := parser.ParseFile(
			fileSet, absolutePath, nil, parser.ImportsOnly,
		)
		if parseErr != nil {
			return parseErr
		}
		imports := make([]string, 0, len(parsed.Imports))
		for _, importSpec := range parsed.Imports {
			value, unquoteErr := strconv.Unquote(importSpec.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			imports = append(imports, value)
		}

		// Use slash-separated paths so comparisons are OS independent.
		relativeSlash := filepath.ToSlash(relative)
		files = append(files, goFile{
			relPath: relativeSlash,
			pkgPath: path.Dir(relativeSlash),
			imports: imports,
		})
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk module: %v", walkErr)
	}
	if len(files) == 0 {
		t.Fatal("no .go files found; the fitness tests would vacuously pass")
	}
	return files
}

// layerFor returns the most specific layer covering a package path.
func layerFor(pkgPath string) (layer, bool) {
	best := layer{}
	found := false
	for _, candidate := range layers {
		if pkgPath != candidate.prefix &&
			!strings.HasPrefix(pkgPath, candidate.prefix+"/") {
			continue
		}
		if !found || len(candidate.prefix) > len(best.prefix) {
			best = candidate
			found = true
		}
	}
	return best, found
}

// isAllowed reports whether an internal import is permitted from a layer.
func isAllowed(target string, allowed []string) bool {
	for _, permitted := range allowed {
		if target == permitted ||
			strings.HasPrefix(target, permitted+"/") {
			return true
		}
	}
	return false
}

// TestDependencyRule is the core fitness function: it fails when any file
// imports an internal package its layer is not allowed to depend on.
func TestDependencyRule(t *testing.T) {
	for _, file := range collectGoFiles(t) {
		currentLayer, known := layerFor(file.pkgPath)
		if !known {
			t.Errorf(
				"%s belongs to no declared layer.\n"+
					"Every package must have an explicit place in the "+
					"architecture. Add it to the layers table in this file "+
					"and document it in docs/ARCHITECTURE.md.",
				file.pkgPath,
			)
			continue
		}

		for _, importPath := range file.imports {
			if !strings.HasPrefix(importPath, modulePath+"/") {
				continue
			}
			target := strings.TrimPrefix(importPath, modulePath+"/")

			// A package may always import itself or its own subpackages.
			if target == file.pkgPath ||
				strings.HasPrefix(target, file.pkgPath+"/") {
				continue
			}
			if isAllowed(target, currentLayer.allowed) {
				continue
			}
			t.Errorf(
				"dependency rule violated\n"+
					"  file:      %s\n"+
					"  layer:     %s\n"+
					"  imports:   %s\n"+
					"  allowed:   %s\n"+
					"  rationale: %s",
				file.relPath,
				currentLayer.prefix,
				target,
				formatAllowed(currentLayer.allowed),
				currentLayer.rationale,
			)
		}
	}
}

func formatAllowed(allowed []string) string {
	if len(allowed) == 0 {
		return "(no internal imports)"
	}
	sorted := append([]string(nil), allowed...)
	sort.Strings(sorted)
	return strings.Join(sorted, ", ")
}

// TestUIFrameworkIsConfinedToPresentation keeps the core portable. The whole
// point of the layering is that replacing Fyne must not touch cryptography,
// storage, or domain logic.
func TestUIFrameworkIsConfinedToPresentation(t *testing.T) {
	allowedPrefixes := []string{"internal/ui", "cmd/password-manager"}

	for _, file := range collectGoFiles(t) {
		for _, importPath := range file.imports {
			if !strings.HasPrefix(importPath, "fyne.io/") {
				continue
			}
			permitted := false
			for _, prefix := range allowedPrefixes {
				if file.pkgPath == prefix ||
					strings.HasPrefix(file.pkgPath, prefix+"/") {
					permitted = true
					break
				}
			}
			if !permitted {
				t.Errorf(
					"UI framework leaked out of the presentation layer\n"+
						"  file:    %s\n"+
						"  imports: %s\n"+
						"  Only internal/ui and the composition root may "+
						"import fyne.io/*, so the core stays reusable behind "+
						"a different interface.",
					file.relPath, importPath,
				)
			}
		}
	}
}

// TestNoFyneInternalPackages keeps mobile packaging on Fyne's documented
// public surface. fyne.io/tools/internal/mobile is tempting because it owns
// the low-level Android builder, but Go's internal-package boundary is not a
// supported application API and would couple the app to one tools checkout.
func TestNoFyneInternalPackages(t *testing.T) {
	for _, file := range collectGoFiles(t) {
		for _, importPath := range file.imports {
			if strings.HasPrefix(importPath, "fyne.io/") &&
				strings.Contains(importPath, "/internal/") {
				t.Errorf(
					"Fyne internal package imported\n"+
						"  file:    %s\n"+
						"  imports: %s\n"+
						"  Android builds must use Fyne's public CLI and APIs.",
					file.relPath,
					importPath,
				)
			}
		}
	}
}

// TestAndroidProtectionAdapterSelection records the honest current
// Android capability boundary. Biometric unlock uses the BiometricPrompt and
// AndroidKeyStore adapter; screen-capture exclusion stays explicitly
// unsupported until a real FLAG_SECURE adapter replaces that selection, and
// the mobile UI must not claim it meanwhile.
func TestAndroidProtectionAdapterSelection(t *testing.T) {
	android := build.Default
	android.GOOS = "android"
	android.GOARCH = "arm64"
	android.CgoEnabled = true

	tests := []struct {
		name      string
		directory string
		wantFile  string
	}{
		{
			name:      "biometrics",
			directory: "internal/platform/biometrics",
			wantFile:  "keystore_android.go",
		},
		{
			name:      "screen guard",
			directory: "internal/platform/screenguard",
			wantFile:  "guard_other.go",
		},
	}

	root := moduleRoot(t)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pkg, err := android.ImportDir(
				filepath.Join(root, filepath.FromSlash(test.directory)),
				build.ImportComment,
			)
			if err != nil {
				t.Fatalf("resolve Android build files: %v", err)
			}
			selected := append([]string(nil), pkg.GoFiles...)
			selected = append(selected, pkg.CgoFiles...)
			for _, name := range selected {
				if name == test.wantFile {
					return
				}
			}
			t.Fatalf(
				"Android selected %v, want explicit adapter %q",
				selected,
				test.wantFile,
			)
		})
	}
}

// TestNoWeakRandomness is a security fitness function. A password manager must
// never draw security-relevant values from math/rand, and forbidding it
// outright removes the judgement call at review time.
func TestNoWeakRandomness(t *testing.T) {
	forbidden := map[string]string{
		"math/rand":    "use crypto/rand",
		"math/rand/v2": "use crypto/rand",
	}

	for _, file := range collectGoFiles(t) {
		for _, importPath := range file.imports {
			remedy, isForbidden := forbidden[importPath]
			if !isForbidden {
				continue
			}
			t.Errorf(
				"forbidden randomness source\n"+
					"  file:    %s\n"+
					"  imports: %s\n"+
					"  remedy:  %s\n"+
					"  Deterministic randomness must not reach key material, "+
					"salts, nonces, credential IDs, or generated passwords.",
				file.relPath, importPath, remedy,
			)
		}
	}
}

// TestNoNetworkAccess enforces the offline guarantee the UI makes to the user.
//
// The create screen, the header, and the privacy section all state that the
// application makes no network connections at all. That is a promise about
// behaviour, so it is verified rather than merely written down: importing a
// networking package anywhere in the first-party tree fails the build.
//
// The check covers our own code, not the dependency graph. Fyne transitively
// links golang.org/x/net for its own reasons; what this guarantees is that no
// code in this repository ever opens a connection.
func TestNoNetworkAccess(t *testing.T) {
	forbidden := []string{
		"net",
		"net/http",
		"net/url",
		"net/rpc",
		"net/smtp",
		"net/textproto",
		"golang.org/x/net",
	}
	isForbidden := func(importPath string) bool {
		for _, candidate := range forbidden {
			if importPath == candidate ||
				strings.HasPrefix(importPath, candidate+"/") {
				return true
			}
		}
		return false
	}

	for _, file := range collectGoFiles(t) {
		for _, importPath := range file.imports {
			if !isForbidden(importPath) {
				continue
			}
			t.Errorf(
				"network package imported in an offline-only application\n"+
					"  file:    %s\n"+
					"  imports: %s\n"+
					"  The UI tells the user this app makes no network "+
					"connections. Either remove the import or change what "+
					"the product promises.",
				file.relPath, importPath,
			)
		}
	}
}

// quantumVulnerablePackages are the imports that provide public-key
// cryptography a large quantum computer breaks with Shor's algorithm: RSA,
// finite-field and elliptic-curve Diffie-Hellman, and elliptic-curve
// signatures. The value names the problem in failure output.
//
// Hybrid post-quantum constructions are on this list too when they only
// arrive through a generic package (crypto/hpke and circl's hpke offer both
// classical and hybrid KEMs), because an import alone cannot tell which KEM a
// file selects. Their uses are listed in quantumVulnerableAllowlist with the
// ADR that reviewed the KEM choice.
var quantumVulnerablePackages = map[string]string{
	"crypto/dsa":                        "finite-field DSA",
	"crypto/ecdh":                       "elliptic-curve Diffie-Hellman",
	"crypto/ecdsa":                      "elliptic-curve signatures",
	"crypto/ed25519":                    "elliptic-curve signatures",
	"crypto/elliptic":                   "elliptic-curve arithmetic",
	"crypto/hpke":                       "HPKE, classical or hybrid KEM",
	"crypto/rsa":                        "RSA",
	"golang.org/x/crypto/curve25519":    "elliptic-curve Diffie-Hellman",
	"golang.org/x/crypto/ed25519":       "elliptic-curve signatures",
	"golang.org/x/crypto/nacl/box":      "elliptic-curve public-key encryption",
	"golang.org/x/crypto/nacl/sign":     "elliptic-curve signatures",
	"golang.org/x/crypto/openpgp":       "RSA and elliptic-curve OpenPGP",
	"golang.org/x/crypto/ssh":           "RSA and elliptic-curve SSH keys",
	"github.com/cloudflare/circl/hpke":  "HPKE, classical or hybrid KEM",
	"github.com/cloudflare/circl/dh":    "elliptic-curve Diffie-Hellman",
	"github.com/cloudflare/circl/ecc":   "elliptic-curve arithmetic",
	"github.com/cloudflare/circl/sign":  "signatures, classical or post-quantum",
	"github.com/cloudflare/circl/kem":   "KEMs, classical or post-quantum",
	"github.com/cloudflare/circl/group": "prime-order groups",
}

// quantumException records one reviewed use of a quantum-vulnerable package.
type quantumException struct {
	// file is the module-relative path of the importing file.
	file string
	// importPath is the reviewed import.
	importPath string
	// requires lists imports the same file must also have, so a hybrid
	// construction cannot silently lose its post-quantum half.
	requires []string
	// reason names the decision record that accepted the use.
	reason string
}

// quantumVulnerableAllowlist is the complete list of places where the code
// may use public-key cryptography that a quantum computer breaks. Each entry
// names the ADR that reviewed it. docs/SECURITY.md lists the same uses for
// readers; keep the two in step.
var quantumVulnerableAllowlist = []quantumException{
	{
		file:       "internal/cryptography/hpke_psk.go",
		importPath: "github.com/cloudflare/circl/hpke",
		reason: "ADR-0020: PMA2 alert records; a post-quantum KEM does not " +
			"fit the 97-byte acoustic record, and HPKE mode_psk keeps a " +
			"recording closed while the 256-bit pairing secret is secret",
	},
	{
		file:       "internal/cryptography/hpke_psk.go",
		importPath: "golang.org/x/crypto/curve25519",
		reason: "ADR-0020: rejects low-order X25519 receiver keys before " +
			"they reach HPKE",
	},
	{
		file:       "build/releasesign/releasesign.go",
		importPath: "crypto/ed25519",
		requires:   []string{"crypto/mldsa"},
		reason: "ADR-0021: release manifests carry an Ed25519 and an " +
			"ML-DSA-65 signature, and both must verify",
	},
	{
		file:       "build/releasesign/releasesign_test.go",
		importPath: "crypto/ed25519",
		requires:   []string{"crypto/mldsa"},
		reason:     "ADR-0021: tests of the hybrid release signature",
	},
	{
		file:       "build/android/package_script_test.go",
		importPath: "crypto/rsa",
		reason: "ADR-0019: checks the RSA proof of rotation in the APK " +
			"signing lineage; post-quantum APK signing waits for Android " +
			"tooling (docs/plans/post-quantum.md, phase 2)",
	},
}

// quantumVulnerableKind returns the problem description for an import, or
// false when the import provides no quantum-vulnerable public-key crypto.
func quantumVulnerableKind(importPath string) (string, bool) {
	for prefix, kind := range quantumVulnerablePackages {
		if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
			return kind, true
		}
	}
	return "", false
}

// TestQuantumVulnerablePublicKeyIsReviewed keeps the public post-quantum
// claims true as the code grows. The vault uses symmetric cryptography only,
// and every public-key primitive that a quantum computer breaks appears only
// where an ADR accepted it. New key establishment must use a hybrid
// ML-KEM-768 + X25519 KEM and new signatures must pair Ed25519 with
// ML-DSA-65 (docs/AI_RULES.md rule 11); either way the change starts with a
// new allowlist entry and its decision record.
func TestQuantumVulnerablePublicKeyIsReviewed(t *testing.T) {
	type key struct{ file, importPath string }
	allowed := make(map[key]quantumException, len(quantumVulnerableAllowlist))
	for _, exception := range quantumVulnerableAllowlist {
		allowed[key{exception.file, exception.importPath}] = exception
	}
	used := make(map[key]bool)

	for _, file := range collectGoFiles(t) {
		imports := make(map[string]bool, len(file.imports))
		for _, importPath := range file.imports {
			imports[importPath] = true
		}
		for _, importPath := range file.imports {
			kind, vulnerable := quantumVulnerableKind(importPath)
			if !vulnerable {
				continue
			}
			exception, ok := allowed[key{file.relPath, importPath}]
			if !ok {
				t.Errorf(
					"unreviewed quantum-vulnerable public-key cryptography\n"+
						"  file:    %s\n"+
						"  imports: %s (%s)\n"+
						"  A large quantum computer breaks this with Shor's "+
						"algorithm. Use a hybrid ML-KEM-768 + X25519 KEM for "+
						"key establishment or Ed25519 + ML-DSA-65 for "+
						"signatures, then record the decision in an ADR and "+
						"add an entry to quantumVulnerableAllowlist.",
					file.relPath, importPath, kind,
				)
				continue
			}
			used[key{file.relPath, importPath}] = true
			for _, required := range exception.requires {
				if !imports[required] {
					t.Errorf(
						"hybrid construction lost its post-quantum half\n"+
							"  file:     %s\n"+
							"  imports:  %s\n"+
							"  missing:  %s\n"+
							"  decision: %s",
						file.relPath, importPath, required, exception.reason,
					)
				}
			}
		}
	}

	for _, exception := range quantumVulnerableAllowlist {
		if !used[key{exception.file, exception.importPath}] {
			t.Errorf(
				"stale quantum allowlist entry\n"+
					"  file:    %s\n"+
					"  imports: %s\n"+
					"  The file no longer imports this package. Remove the "+
					"entry so the list keeps matching the code and "+
					"docs/SECURITY.md.",
				exception.file, exception.importPath,
			)
		}
	}
}

// TestDomainHasNoThirdPartyDependencies keeps the innermost layer free of
// vendor lock-in: entities must be expressible with the standard library
// alone, which is what makes them portable to any future interface or storage.
func TestDomainHasNoThirdPartyDependencies(t *testing.T) {
	for _, file := range collectGoFiles(t) {
		if file.pkgPath != "internal/domain" {
			continue
		}
		for _, importPath := range file.imports {
			if isStandardLibrary(importPath) {
				continue
			}
			t.Errorf(
				"domain layer depends on non-stdlib package\n"+
					"  file:    %s\n"+
					"  imports: %s\n"+
					"  The domain must stay expressible with the standard "+
					"library so it survives changes to storage and UI.",
				file.relPath, importPath,
			)
		}
	}
}

// isStandardLibrary reports whether an import path is part of the Go standard
// library. Standard library paths have no dot in their first path segment.
func isStandardLibrary(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}

// TestUnsafeIsAbsentFromSecurityCore prevents memory-model shortcuts in the
// packages that handle key material and ciphertext.
func TestUnsafeIsAbsentFromSecurityCore(t *testing.T) {
	securityCore := []string{
		"internal/cryptography",
		"internal/storage",
		"internal/generator",
		"internal/entropy",
		"internal/passwordstrength",
		"internal/application",
		"internal/domain",
	}

	for _, file := range collectGoFiles(t) {
		inCore := false
		for _, prefix := range securityCore {
			if file.pkgPath == prefix ||
				strings.HasPrefix(file.pkgPath, prefix+"/") {
				inCore = true
				break
			}
		}
		if !inCore {
			continue
		}
		for _, importPath := range file.imports {
			if importPath == "unsafe" {
				t.Errorf(
					"unsafe imported in the security core\n"+
						"  file: %s\n"+
						"  The security core must stay verifiable under the "+
						"race detector and normal Go memory rules.",
					file.relPath,
				)
			}
		}
	}
}

// TestEveryLayerPrefixExists guards the fitness functions themselves. If a
// package is renamed or removed, the corresponding rule would silently stop
// matching anything and the other tests would pass vacuously.
func TestEveryLayerPrefixExists(t *testing.T) {
	files := collectGoFiles(t)
	for _, declared := range layers {
		matched := false
		for _, file := range files {
			if file.pkgPath == declared.prefix ||
				strings.HasPrefix(file.pkgPath, declared.prefix+"/") {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf(
				"layer %q matches no package on disk.\n"+
					"A stale rule silently stops enforcing anything. Remove "+
					"it or fix the prefix.",
				declared.prefix,
			)
		}
	}
}
