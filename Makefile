.PHONY: help server server-pkcs11 agent frontend proto proto-go proto-ts clean test test-pkcs11 test-frontend e2e security security-go security-frontend security-secrets install-security-tools lint lint-server lint-agent lint-e2e lint-frontend check-frontend-tokens install-deps dev \
        packages packages-agent packages-server

# Versioning — override with: make packages VERSION=1.2.3
# Defaults to 0.0.0.git<sha> so local builds produce a dpkg/rpm/apk-valid version.
# dpkg requires the version to start with a digit; plain "dev" is rejected.
GIT_SHA     := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
VERSION     ?= 0.0.0.git$(GIT_SHA)
# Target architecture — override with: make packages ARCH=arm64
ARCH        ?= amd64
# APK version — Alpine requires strictly numeric dot-components (e.g. 1.2.3).
# Strip the git suffix for local dev builds; release builds set VERSION to a
# plain semver so this falls through to VERSION unchanged.
APK_VERSION ?= $(shell echo "$(VERSION)" | sed 's/\.git.*//')

# Default target
help:
	@echo "Bor Policy Management System - Makefile"
	@echo ""
	@echo "Available targets:"
	@echo "  help               - Show this help message"
	@echo "  server             - Build the Go server"
	@echo "  agent              - Build the Go agent"
	@echo "  frontend           - Build the React frontend"
	@echo "  proto              - Generate code from Protocol Buffers"
	@echo "  test               - Run all tests"
	@echo "  test-server        - Run server tests"
	@echo "  test-agent         - Run agent tests"
	@echo "  test-frontend      - Run frontend component tests"
	@echo "  e2e                - Run end-to-end tests in containers (podman or docker)"
	@echo "  security           - Scan for known vulnerabilities and leaked secrets"
	@echo "  lint               - Run linters"
	@echo "  lint-server        - Lint Go server code"
	@echo "  lint-agent         - Lint Go agent code"
	@echo "  lint-e2e           - Lint the end-to-end test module"
	@echo "  lint-frontend      - Lint frontend accessibility (jsx-a11y)"
	@echo "  check-frontend-tokens - Ban --pf-v5-* vars and ratchet raw hex in frontend src"
	@echo "  clean              - Clean build artifacts"
	@echo "  install-deps       - Install development dependencies"
	@echo "  dev                - Start development environment"
	@echo "  docker             - Build Docker images"
	@echo "  packages           - Build all packages (deb/rpm/apk/archlinux)"
	@echo "  packages-agent     - Build agent packages only"
	@echo "  packages-server    - Build server packages only"
	@echo ""
	@echo "Package versioning:  make packages VERSION=1.2.3 ARCH=amd64"
	@echo "All builds use GOFIPS140=$(FIPS_MODULE) (Go FIPS 140-3 crypto module, see below)."
	@echo "FIPS enforcement:    GODEBUG=fips140=on ./server  (restricts to FIPS-approved algorithms at runtime)"
	@echo ""
	@echo "HSM / PKCS#11 build (requires CGO and a C compiler):"
	@echo "  make server-pkcs11"

# All Go builds pin a Go FIPS 140-3 cryptographic module snapshot with
# GOFIPS140, so the binary contains that implementation regardless of the
# host Go toolchain.
#
# v1.26.0 is the module in FIPS 140-3 validation ("in process"). It is the
# first that implements ML-DSA (FIPS 204), which the post-quantum CA needs.
# v1.0.0 is the certified module (CAVP A6650) but has no ML-DSA; build with
# FIPS_MODULE=v1.0.0 for a certified-module binary without the post-quantum
# CA (ML-KEM key exchange works with both).
# To enforce FIPS-only algorithms at runtime: GODEBUG=fips140=on ./server
FIPS_MODULE ?= v1.26.0

# The server and the agent are built without cgo, so the binaries take
# nothing from the C compiler and the C library of the build host: no x86-64
# level, no minimum glibc version. Users and groups are looked up with the
# userdb package instead of os/user, which needs cgo to see directory
# accounts.

# Build server
server:
	@echo "Building server (FIPS 140-3, version=$(VERSION), arch=$(ARCH))..."
	cd server && GOFIPS140=$(FIPS_MODULE) GOARCH=$(ARCH) CGO_ENABLED=0 go build \
		-ldflags "-X main.Version=$(VERSION)" \
		-o server ./cmd/server

# Build server with PKCS#11 HSM support (requires CGO and a C compiler)
server-pkcs11:
	@echo "Building server (FIPS 140-3 + PKCS#11 HSM support, version=$(VERSION), arch=$(ARCH))..."
	cd server && GOFIPS140=$(FIPS_MODULE) GOARCH=$(ARCH) CGO_ENABLED=1 go build \
		-tags pkcs11 \
		-ldflags "-X main.Version=$(VERSION)" \
		-o server ./cmd/server

# Build frontend
frontend:
	@echo "Building frontend..."
	cd server/web/frontend && npm install && npm run build

# Build agent
agent:
	@echo "Building agent (FIPS 140-3, version=$(VERSION), arch=$(ARCH))..."
	cd agent && GOFIPS140=$(FIPS_MODULE) GOARCH=$(ARCH) CGO_ENABLED=0 go build \
		-ldflags "-X main.Version=$(VERSION)" \
		-o bor-agent ./cmd/agent

# Regenerate dconf built-in schema catalogue from the local system's GSettings schemas.
# Run this on a reference GNOME installation to refresh server/assets/dconf_builtin_schemas.json.
# Use SCHEMAS_DIR to point at a directory with copied .gschema.xml files from another system.
update-dconf-schemas:
	@echo "Generating dconf built-in schema catalogue..."
	cd agent && go run ./cmd/gen-dconf-schemas \
		--schemas-dir $${SCHEMAS_DIR:-/usr/share/glib-2.0/schemas} \
		--out ../server/assets/dconf_builtin_schemas.json
	@echo "Done. Commit server/assets/dconf_builtin_schemas.json."

# Regenerate polkit built-in action catalogue from the local system's polkit actions.
# Run this on a reference Linux installation with polkit installed to refresh
# server/assets/polkit_builtin_actions.json.
update-polkit-actions:
	@echo "Generating polkit built-in action catalogue..."
	cd agent && go run ./cmd/gen-polkit-actions \
		--out ../server/assets/polkit_builtin_actions.json
	@echo "Done. Commit server/assets/polkit_builtin_actions.json."

# Regenerate the TypeScript copy of the built-in KDE settings catalogue
# (server/assets/kconfig_builtin_catalogue.json) that the web UI bundles.
kconfig-catalogue:
	@echo "Generating KDE settings catalogue (TypeScript)..."
	cd server/web/frontend && node scripts/gen-kconfig-catalogue.mjs
	@echo "Done. Commit server/web/frontend/src/generated/kconfig_catalogue.ts."

# Generate Protocol Buffers (Go + TypeScript)
proto: proto-go proto-ts proto-ui

proto-go:
	@echo "Generating Go protobuf code..."
	mkdir -p server/pkg/grpc/borui
	protoc --go_out=server/pkg/grpc/borui --go_opt=paths=source_relative \
		-I proto/bor \
		proto/bor/ui.proto
	mkdir -p server/pkg/grpc/policy
	protoc --go_out=server/pkg/grpc/policy --go_opt=paths=source_relative \
		--go-grpc_out=server/pkg/grpc/policy --go-grpc_opt=paths=source_relative \
		-I proto/policy -I proto/bor \
		proto/policy/*.proto
	mkdir -p server/pkg/grpc/audit
	protoc --go_out=server/pkg/grpc/audit --go_opt=paths=source_relative \
		-I proto/audit proto/audit/audit.proto
	mkdir -p server/pkg/grpc/export
	protoc --go_out=server/pkg/grpc/export --go_opt=paths=source_relative \
		-I proto/export proto/export/export.proto

proto-ts:
	@echo "Generating TypeScript protobuf types..."
	mkdir -p server/web/frontend/src/generated/proto
	cd server/web/frontend && \
	protoc \
		--plugin=node_modules/.bin/protoc-gen-ts_proto \
		--ts_proto_out=src/generated/proto \
		--ts_proto_opt=onlyTypes=true,snakeToCamel=false,outputServices=false \
		-I ../../../proto/policy -I ../../../proto/bor \
		../../../proto/policy/*.proto

proto-ui:
	@echo "Generating policy UI metadata (TypeScript)..."
	mkdir -p server/web/frontend/src/generated/proto
	cd server/web/frontend && \
	protoc \
		--plugin=$(shell which protoc-gen-bor-ui) \
		--bor-ui_out=src/generated/proto \
		-I ../../../proto/policy -I ../../../proto/bor \
		../../../proto/policy/*.proto

# Run all tests
test: test-server test-agent

# Run server tests
test-server:
	@echo "Running server tests..."
	cd server && go test -v ./...

# Run agent tests
test-agent:
	@echo "Running agent tests..."
	cd agent && go test -v ./...

# Run the tests that need a PKCS#11 token against a throwaway SoftHSM token
# (needs softhsm2-util and a C compiler).
test-pkcs11:
	@echo "Running PKCS#11 tests against SoftHSM..."
	./scripts/test-pkcs11.sh

# Run frontend component tests (needs the npm dependencies installed)
test-frontend:
	@echo "Running frontend tests..."
	cd server/web/frontend && npm test

# End-to-end tests: server, PostgreSQL and agents in containers (podman or
# docker; BOR_E2E_RUNTIME selects one). See doc/development/e2e-tests.md.
e2e:
	@echo "Running end-to-end tests..."
	cd e2e && go test -tags e2e -count=1 -v -timeout 30m ./...

# Run all linters
lint: lint-server lint-agent lint-e2e lint-frontend check-frontend-tokens

# Lint server code
lint-server:
	@echo "Linting server code..."
	cd server && golangci-lint run ./...

# Lint agent code
lint-agent:
	@echo "Linting agent code..."
	cd agent && golangci-lint run ./...

# Lint the end-to-end test module
lint-e2e:
	@echo "Linting end-to-end tests..."
	cd e2e && golangci-lint run ./...

# Security scans, the same as the "Security scan" job in CI.
#   security-go        known vulnerabilities the Go code can reach
#   security-frontend  known vulnerabilities in the shipped npm dependencies
#   security-secrets   secrets anywhere in the git history; findings that
#                      were checked are listed in .gitleaksignore
GOVULNCHECK_VERSION ?= v1.10.0
GITLEAKS_VERSION    ?= v8.30.1

security: security-go security-frontend security-secrets

security-go:
	@echo "Checking Go dependencies for known vulnerabilities..."
	./scripts/govulncheck.sh

security-frontend:
	@echo "Checking shipped npm dependencies for known vulnerabilities..."
	cd server/web/frontend && npm audit --omit=dev --audit-level=high

# Every branch and tag plus the checked-out commit, without gh-pages: that
# branch holds only the built documentation, whose sources are scanned on
# the branches they come from.
GITLEAKS_LOG_OPTS ?= --full-history HEAD --tags --exclude=gh-pages --branches --exclude=*/gh-pages --remotes

security-secrets:
	@echo "Checking the git history for secrets..."
	gitleaks git --redact --no-banner --log-opts="$(GITLEAKS_LOG_OPTS)" .

install-security-tools:
	go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	go install github.com/zricethezav/gitleaks/v8@$(GITLEAKS_VERSION)

# Lint frontend accessibility (eslint-plugin-jsx-a11y). Requires deps: npm install.
lint-frontend:
	@echo "Linting frontend accessibility..."
	cd server/web/frontend && npm run lint

# Frontend design-token guardrail: ban legacy --pf-v5-* variables and ratchet
# raw hex colour literals in component code. Pure grep, no npm deps needed.
check-frontend-tokens:
	@echo "Checking frontend design tokens..."
	./scripts/check-frontend-tokens.sh

# Build packages (deb, rpm, apk, archlinux) using nfpm
packages: packages-agent packages-server

# A binary linked with cgo takes the x86-64 level of the C startup files of
# the build host. On a host whose C library is built for x86-64-v2 or later
# (RHEL 9 and 10, the amd64v3 variant of Ubuntu) the result is marked as
# needing that level, and the dynamic loader of an older CPU, or of a virtual
# machine with a basic CPU model, refuses it with "CPU ISA level is lower
# than required". The regular builds have no cgo and carry no such mark;
# this check stops packaging if a binary built another way (server-pkcs11,
# or cgo switched back on) asks for more than the baseline.
define check-x86-64-baseline
	@if [ "$(ARCH)" = "amd64" ]; then \
		command -v readelf >/dev/null || { echo "ERROR: readelf (binutils) is needed to check $(1)"; exit 1; }; \
		if readelf -n $(1) | grep 'x86 ISA needed' | grep -q 'x86-64-v[234]'; then \
			echo "ERROR: $(1) needs more than the x86-64 baseline:"; \
			readelf -n $(1) | grep 'x86 ISA needed'; \
			echo "Build with CGO_ENABLED=0 (make agent, make server), or on a host with a baseline C library."; \
			exit 1; \
		fi; \
	fi
endef

packages-agent: agent
	@echo "Building bor-agent packages (version=$(VERSION) apk=$(APK_VERSION) arch=$(ARCH))..."
	$(call check-x86-64-baseline,agent/bor-agent)
	@mkdir -p builds
	VERSION=$(VERSION)     ARCH=$(ARCH) nfpm package --config packaging/nfpm-agent.yaml --packager deb        --target builds/
	VERSION=$(VERSION)     ARCH=$(ARCH) nfpm package --config packaging/nfpm-agent.yaml --packager rpm        --target builds/
	VERSION=$(APK_VERSION) ARCH=$(ARCH) nfpm package --config packaging/nfpm-agent.yaml --packager apk        --target builds/
	VERSION=$(VERSION)     ARCH=$(ARCH) nfpm package --config packaging/nfpm-agent.yaml --packager archlinux  --target builds/
	@echo "Agent packages written to builds/"

packages-server: server frontend
	@echo "Building bor-server packages (version=$(VERSION) apk=$(APK_VERSION) arch=$(ARCH))..."
	$(call check-x86-64-baseline,server/server)
	@mkdir -p builds
	VERSION=$(VERSION)     ARCH=$(ARCH) nfpm package --config packaging/nfpm-server.yaml --packager deb        --target builds/
	VERSION=$(VERSION)     ARCH=$(ARCH) nfpm package --config packaging/nfpm-server.yaml --packager rpm        --target builds/
	VERSION=$(APK_VERSION) ARCH=$(ARCH) nfpm package --config packaging/nfpm-server.yaml --packager apk        --target builds/
	VERSION=$(VERSION)     ARCH=$(ARCH) nfpm package --config packaging/nfpm-server.yaml --packager archlinux  --target builds/
	@echo "Server packages written to builds/"

# Assemble the static agent package repository (apt/dnf metadata + manifest)
# from the bor-agent packages already present in builds/. The tree ships
# inside the bor-server package and the container image at
# /usr/share/bor/agent-repo — run this BEFORE packages-server so the server
# package carries the repo (CI does; without it the server package contains
# only the placeholder and the feature stays off).
# Set SIGN_KEY_ID to a GPG key id to sign (CI does; unsigned = dev only).
# Requires apt-ftparchive, createrepo_c and jq — Debian-family tooling; on
# other distros run scripts/assemble-agent-repo.sh inside a debian container.
agent-repo:
	@echo "Assembling agent package repository (version=$(VERSION))..."
	VERSION=$(VERSION) APK_VERSION=$(APK_VERSION) PACKAGES_DIR=builds \
		OUT_DIR=builds/agent-repo SIGN_KEY_ID=$(SIGN_KEY_ID) \
		scripts/assemble-agent-repo.sh

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -rf server/server
	rm -rf agent/bor-agent
	rm -rf server/pkg/grpc/policy/*.pb.go
	rm -rf server/pkg/grpc/borui/*.pb.go
	rm -rf server/web/frontend/src/generated/proto/
	rm -rf builds/

# Install development dependencies
install-deps:
	@echo "Installing development dependencies..."
	@echo "Installing Go tools..."
	go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
	go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	$(MAKE) install-security-tools
	go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.3  # same release as CI, so local and CI packages match
	@echo "Installing protoc-gen-bor-ui plugin..."
	cd server && go install ./cmd/protoc-gen-bor-ui
	@echo "Installing TypeScript proto plugin..."
	cd server/web/frontend && npm install
	@echo ""
	@echo "Note: Please ensure you have installed:"
	@echo "  - Protocol Buffers compiler (protoc)"

# Start development environment
dev:
	@echo "Starting development environment..."
	podman-compose up -d postgres
	@echo "Database started on localhost:5432"
	@echo ""
	@echo "To run server: make server && cd server && ./server"
	@echo "To run agent: make agent && cd agent && ./bor-agent"

# Build Docker images
docker:
	@echo "Building Docker images..."
	@mkdir -p builds/agent-repo
	podman build -t bor-server:latest -f server/Containerfile .

# Format code
fmt:
	@echo "Formatting code..."
	cd server && go fmt ./...
	cd agent && go fmt ./...
	cd e2e && go fmt ./...

# Run server in development mode
run-server:
	cd server && GOFIPS140=$(FIPS_MODULE) go run ./cmd/server

# Database migrations
migrate-up:
	@echo "Running database migrations..."
	cd server && go run ./cmd/migrate up

migrate-down:
	@echo "Rolling back database migrations..."
	cd server && go run ./cmd/migrate down

# Coverage
coverage:
	@echo "Generating coverage report..."
	cd server && go test -coverprofile=coverage.out ./...
	cd server && go tool cover -html=coverage.out -o coverage.html
	cd agent && go test -coverprofile=coverage.out ./...
	cd agent && go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage reports generated"
