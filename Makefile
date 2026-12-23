# Password manager - single entry point for every development gate.
#
# `make help` lists the targets. `make check` runs everything CI runs except
# the platform-specific native builds, and is what you should run before
# opening a pull request.

SHELL := /bin/bash
.DEFAULT_GOAL := help

# Pinned analysis tooling. Versions must match .github/workflows/ci.yml so a
# local pass and a CI pass mean the same thing.
STATICCHECK_VERSION := v0.8.2
GOVULNCHECK_VERSION := v1.10.0
GOLANGCI_VERSION    := v2.12.2
CYCLONEDX_VERSION   := v1.10.0
WINRES_VERSION      := v0.3.3
FYNE_VERSION        := v1.7.2

TOOLS_DIR   := $(CURDIR)/.tools
DIST_DIR    := $(CURDIR)/dist
COVERAGE    := $(DIST_DIR)/coverage.out
VERSION     := $(shell tr -d '[:space:]' < VERSION)
FUZZTIME    ?= 10s

# Packages that must meet the coverage floor. The UI and composition root are
# excluded: they are verified by headless screen tests and a native smoke
# launch rather than by statement coverage.
CORE_PKGS := ./internal/application/... ./internal/cryptography/... \
	./internal/domain/... ./internal/entropy/... ./internal/generator/... \
	./internal/passwordstrength/... \
	./internal/platform/... ./internal/storage/...
COVERAGE_FLOOR ?= 75

# Release signing (ADR-0021). The tool is a separate Go module so the app
# keeps its Go floor; the private keys live outside the repository.
RELEASESIGN_DIR := $(CURDIR)/build/releasesign
RELEASE_PUBKEYS := $(RELEASESIGN_DIR)/keys
RELEASE_KEYS    ?= $(HOME)/.config/syntrope/keys/release-signing
RELEASE_SUMS    := $(DIST_DIR)/SHA256SUMS

export CGO_ENABLED := 1

.PHONY: help
help: ## Show this help
	@echo "Password manager $(VERSION)"
	@echo ""
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------- development

.PHONY: deps
deps: ## Download module dependencies
	go mod download

.PHONY: fmt
fmt: ## Format all Go source
	gofmt -w .

.PHONY: run
run: ## Run the app from source
	go run ./cmd/password-manager

.PHONY: build
build: ## Build the desktop executable into dist/
	@mkdir -p $(DIST_DIR)
	go build -o $(DIST_DIR)/password-manager ./cmd/password-manager

# --------------------------------------------------------------------- gates

.PHONY: check
check: verify-fmt verify-tidy test test-race vet lint vuln fuzz releasesign-check ## Run every gate
	@echo ""
	@echo "All gates passed."

.PHONY: verify-fmt
verify-fmt: ## Fail if any file is unformatted
	@unformatted="$$(gofmt -l . | grep -v '^dist/' || true)"; \
	if [ -n "$$unformatted" ]; then \
		printf 'Unformatted files:\n%s\n' "$$unformatted"; \
		exit 1; \
	fi

.PHONY: verify-tidy
verify-tidy: ## Fail if go.mod or go.sum is not tidy
	@go mod verify
	@cp go.mod go.mod.bak && cp go.sum go.sum.bak
	@go mod tidy
	@if ! cmp -s go.mod go.mod.bak || ! cmp -s go.sum go.sum.bak; then \
		mv go.mod.bak go.mod; mv go.sum.bak go.sum; \
		echo "go.mod/go.sum are not tidy; run: go mod tidy"; \
		exit 1; \
	fi
	@rm -f go.mod.bak go.sum.bak

.PHONY: test
test: ## Run the test suite
	go test -count=1 ./...

.PHONY: test-race
test-race: ## Run the test suite under the race detector
	go test -race -count=1 ./...

.PHONY: arch
arch: ## Run only the architecture fitness tests
	go test -count=1 -v ./tests/

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: lint
lint: $(TOOLS_DIR)/staticcheck ## Run staticcheck
	$(TOOLS_DIR)/staticcheck ./...

.PHONY: lint-full
lint-full: $(TOOLS_DIR)/golangci-lint ## Run the full golangci-lint suite
	$(TOOLS_DIR)/golangci-lint run

.PHONY: vuln
vuln: $(TOOLS_DIR)/govulncheck ## Scan for reachable vulnerabilities
	$(TOOLS_DIR)/govulncheck ./...

.PHONY: fuzz
fuzz: ## Run both PMV1 fuzz targets (FUZZTIME=10s)
	go test ./internal/storage -run='^$$' -fuzz='^FuzzParseContainer$$' -fuzztime=$(FUZZTIME)
	go test ./internal/storage -run='^$$' -fuzz='^FuzzOpen$$' -fuzztime=$(FUZZTIME)

.PHONY: bench
bench: ## Run benchmarks
	go test -run='^$$' -bench=. -benchmem ./internal/...

# ------------------------------------------------------------------ coverage

.PHONY: cover
cover: ## Measure coverage and enforce the per-package floor
	@mkdir -p $(DIST_DIR)
	go test -count=1 -covermode=atomic -coverprofile=$(COVERAGE) $(CORE_PKGS)
	@go tool cover -func=$(COVERAGE) | tail -1
	@total="$$(go tool cover -func=$(COVERAGE) | tail -1 | awk '{print $$3}' | tr -d '%')"; \
	awk -v t="$$total" -v f="$(COVERAGE_FLOOR)" 'BEGIN { \
		if (t+0 < f+0) { \
			printf "coverage %.1f%% is below the %d%% floor\n", t, f; exit 1 \
		} else { \
			printf "coverage %.1f%% meets the %d%% floor\n", t, f \
		} }'

.PHONY: cover-html
cover-html: cover ## Open the coverage report in a browser
	go tool cover -html=$(COVERAGE)

# ----------------------------------------------------------------- packaging

.PHONY: package-macos
package-macos: ## Build the macOS .dmg installer
	build/darwin/package.sh

.PHONY: package-linux
package-linux: ## Build the Linux tarball and .desktop entry
	build/linux/package.sh

.PHONY: package-windows
package-windows: ## Build the Windows .zip package
	build/windows/package.sh

.PHONY: package-android
package-android: ## Build, sign with the release key and verify the Android arm64 APK
	build/android/package.sh

.PHONY: package-android-fast
package-android-fast: ## Build and sign the Android arm64 APK without tests
	build/android/package.sh --skip-tests

.PHONY: icon
icon: ## Regenerate every icon derived from logo-app.png
	go run ./build/icongen \
	  --source logo-app.png \
	  --output assets/Icon.png --size 1024 \
	  --ico assets/app.ico --png-set winres/icons \
	  --windows-runtime-icon internal/ui/windows_app_icon.png \
	  --ui-mark internal/ui/logo_mark.png \
	  --ui-mark-source assets/logo-mark-transparent.png

.PHONY: releasesign-check
releasesign-check: $(TOOLS_DIR)/staticcheck ## Vet, test and lint the release-signing tool
	cd $(RELEASESIGN_DIR) && go mod verify && go vet ./... && \
		go test -count=1 ./... && $(TOOLS_DIR)/staticcheck ./...

.PHONY: release-sums
release-sums: ## Write dist/SHA256SUMS for this version's artifacts
	@cd $(DIST_DIR) && ls PasswordManager-$(VERSION)-* >/dev/null && \
		shasum -a 256 PasswordManager-$(VERSION)-* > SHA256SUMS && cat SHA256SUMS

.PHONY: release-sign
release-sign: ## Sign dist/SHA256SUMS with Ed25519 + ML-DSA-65 (RELEASE_KEYS=dir)
	@case "$$(cd "$(RELEASE_KEYS)" 2>/dev/null && pwd -P)/" in \
		"$$(pwd -P)/"*) echo "RELEASE_KEYS must be outside the repository"; exit 1;; \
	esac
	cd $(RELEASESIGN_DIR) && go run . sign -keys "$(RELEASE_KEYS)" \
		-pub "$(RELEASE_PUBKEYS)" "$(RELEASE_SUMS)"

.PHONY: release-verify
release-verify: ## Verify both signatures on dist/SHA256SUMS
	cd $(RELEASESIGN_DIR) && go run . verify -pub "$(RELEASE_PUBKEYS)" "$(RELEASE_SUMS)"
	cd $(DIST_DIR) && shasum -a 256 -c SHA256SUMS

.PHONY: sbom
sbom: $(TOOLS_DIR)/cyclonedx-gomod ## Generate a CycloneDX SBOM
	@mkdir -p $(DIST_DIR)
	$(TOOLS_DIR)/cyclonedx-gomod mod -json -licenses -output $(DIST_DIR)/sbom.json
	@echo "Wrote $(DIST_DIR)/sbom.json"

# --------------------------------------------------------------------- tools

$(TOOLS_DIR)/staticcheck:
	GOBIN=$(TOOLS_DIR) go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)

$(TOOLS_DIR)/govulncheck:
	GOBIN=$(TOOLS_DIR) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

$(TOOLS_DIR)/golangci-lint:
	GOBIN=$(TOOLS_DIR) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION)

$(TOOLS_DIR)/cyclonedx-gomod:
	GOBIN=$(TOOLS_DIR) go install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@$(CYCLONEDX_VERSION)

$(TOOLS_DIR)/go-winres:
	GOBIN=$(TOOLS_DIR) go install github.com/tc-hib/go-winres@$(WINRES_VERSION)

$(TOOLS_DIR)/fyne:
	GOBIN=$(TOOLS_DIR) go install fyne.io/tools/cmd/fyne@$(FYNE_VERSION)

.PHONY: tools
tools: $(TOOLS_DIR)/staticcheck $(TOOLS_DIR)/govulncheck \
	$(TOOLS_DIR)/golangci-lint $(TOOLS_DIR)/cyclonedx-gomod ## Install pinned tools

.PHONY: clean
clean: ## Remove build output
	rm -rf $(DIST_DIR) "Password manager.app"

.PHONY: clean-tools
clean-tools: ## Remove locally installed tools
	rm -rf $(TOOLS_DIR)
