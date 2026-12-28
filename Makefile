# Project identity comes from IDEA.md, then the remote, then the directory path.
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)$$|\1|; s|\.git$$||' || basename "$$(pwd)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$$(dirname "$$(pwd)")")
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif

# Version precedence: VERSION env (?= respects it) > release.txt > "devel" fallback
VERSION ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)

# BuildEpoch — Unix build timestamp (seconds, UTC); the single captured time
# source. Lets the updater detect a newer daily build; BUILD_DATE below is
# derived from it, not captured independently.
BUILD_EPOCH := $(shell date -u +%s)
# Build info — ISO 8601 / RFC 3339 UTC, derived from BUILD_EPOCH
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo "N/A")

# Official site URL: the first site.txt line wins, then the environment, then empty.
OFFICIAL_SITE_RESULT := $(shell awk 'BEGIN { site = ENVIRON["OFFICIAL_SITE"]; if (ARGC > 1 && (getline file_site < ARGV[1]) > 0) site = file_site; if (site == "" || site ~ /^https?:\/\/[A-Za-z0-9._~:/?#@!&()*+,;=%-]*$$/) printf "valid %s", site; else printf "invalid" }' site.txt)
ifeq ($(firstword $(OFFICIAL_SITE_RESULT)),invalid)
$(error OFFICIAL_SITE must be empty or an http(s) URL containing only URL-safe characters)
endif
OFFICIAL_SITE := $(word 2,$(OFFICIAL_SITE_RESULT))

# Use the public repository docs tree until an owner configures a live host.
DOCS_URL ?= https://github.com/webappsgo/tachyonci/tree/main/docs
export VERSION OFFICIAL_SITE DOCS_URL

# Linker flags to embed build info
# BuildDate is NOT embedded here - it is derived from BuildEpoch in the app's init()
LDFLAGS := -s -w \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)' \
	-X 'main.DocumentationURL=$(DOCS_URL)' \
	-X 'main.projectName=$(PROJECT_NAME)'

DEBUG_LDFLAGS := \
	-X 'main.Version=$(VERSION)' \
	-X 'main.CommitID=$(COMMIT_ID)' \
	-X 'main.BuildEpoch=$(BUILD_EPOCH)' \
	-X 'main.OfficialSite=$(OFFICIAL_SITE)' \
	-X 'main.DocumentationURL=$(DOCS_URL)' \
	-X 'main.projectName=$(PROJECT_NAME)'
DEBUG_GCFLAGS := all=-N -l

# Go outputs and caches stay outside the checkout in the canonical project temp root.
TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR ?= $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
BINDIR = $(PROJECT_TMP_DIR)/go/bin
RELDIR = $(PROJECT_TMP_DIR)/go/release
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
EXTRA_DOCKER_MOUNTS ?=

# Build targets (space-separated — consumed by shell for-loops; all 8 platforms)
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64

# Resource limits — overrideable; prevents any single container from starving concurrent agent builds
DOCKER_MEM  ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
TEST_NETWORK := $(PROJECT_NAME)-$(shell od -An -N4 -tx1 /dev/urandom | tr -d ' \\n')

# Docker - Set REGISTRY based on your platform (ghcr.io, registry.gitlab.com, git.example.com)
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)
BUILD_HELPER_IMAGE ?= local/tachyonci-build-helper:trivy-0.77.0-gitleaks-8.30.1-syft-1.57.2-go-licenses-2.0.1
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name $(PROJECT_NAME)-$$(od -An -N4 -tx4 /dev/urandom | tr -d ' \n') \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v $(PWD):/app \
	-v $(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR) \
	$(EXTRA_DOCKER_MOUNTS) \
	-v $(GO_CACHE):/usr/local/share/go/pkg/mod \
	-v $(GO_BUILD):/usr/local/share/go/cache \
	-w /app \
	-e PROJECT_TMP_DIR=$(PROJECT_TMP_DIR) \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod \
	-e XDG_CACHE_HOME=$(GO_BUILD)/xdg \
	-e GOCACHE=/usr/local/share/go/cache \
	-e CGO_ENABLED=0 \
	-e GOFLAGS=-buildvcs=false
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest
GO_TEST_DOCKER := $(GO_DOCKER_RUN) --network $(TEST_NETWORK) --tmpfs /tmp:rw,exec,size=4g casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build release docker test clean help

# =============================================================================
# BUILD - Build all platforms + local binary (via Docker with cached modules)
# =============================================================================
build: clean
	@mkdir -p $(BINDIR) $(GO_CACHE) $(GO_BUILD) "$(PROJECT_TMP_DIR)/runs"
	@echo "Building version $(VERSION)..."
	@BUILD_TMPDIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-build-XXXXXX"); \
	trap 'rm -r -- "$$BUILD_TMPDIR"' EXIT INT TERM; \
	$(GO_DOCKER_RUN) --tmpfs "$$BUILD_TMPDIR:rw,exec,size=4g" -e TMPDIR="$$BUILD_TMPDIR" -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -c ' \
		set -e; \
		go mod tidy; \
		go mod download; \
		./scripts/verify-generated-api.sh; \
		echo "Building $(PROJECT_NAME) (local platform)..."; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME) ./src; \
		if [ -d src/client ]; then \
			echo "Building $(PROJECT_NAME)-cli (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli ./src/client; \
		fi; \
		if [ -d src/agent ]; then \
			echo "Building $(PROJECT_NAME)-agent (local platform)..."; \
			GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-agent ./src/agent; \
		fi; \
		for platform in $(PLATFORMS); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; fi; \
			if [ -d src/agent ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o $(BINDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT ./src/agent; fi; \
		done'
	@echo "Build complete: $(BINDIR)/"

# =============================================================================
# RELEASE - Build production artifacts locally (CI/CD publishes releases)
# =============================================================================
release:
	@mkdir -p "$(RELDIR)" "$(GO_CACHE)" "$(GO_BUILD)" "$(PROJECT_TMP_DIR)/runs"
	@find "$(RELDIR)" -mindepth 1 -maxdepth 1 -exec rm -r -- {} +
	@echo "Building production artifacts for $(VERSION)..."
	@BUILD_TMPDIR=$$(mktemp -d "$(PROJECT_TMP_DIR)/runs/$(INTERNAL_NAME)-release-XXXXXX"); \
	trap 'rm -r -- "$$BUILD_TMPDIR"' EXIT INT TERM; \
	$(GO_DOCKER_RUN) --tmpfs "$$BUILD_TMPDIR:rw,exec,size=4g" -e TMPDIR="$$BUILD_TMPDIR" -e BUILD_LDFLAGS="$(LDFLAGS)" casjaysdev/go:latest sh -c ' \
		set -eu; \
		go mod tidy; \
		go mod download; \
		./scripts/verify-generated-api.sh; \
		for platform in $(PLATFORMS); do \
			OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; \
			if [ "$$OS" = "windows" ]; then EXT=".exe"; fi; \
			echo "Building server $$OS/$$ARCH..."; \
			GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT ./src; \
			if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT ./src/client; fi; \
			if [ -d src/agent ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o $(RELDIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT ./src/agent; fi; \
		done'
	@echo "$(VERSION)" > $(RELDIR)/version.txt
	@tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='binaries' --exclude='releases' --exclude='*.tar.gz' -czf $(RELDIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz .
	@$(GO_DOCKER) cyclonedx-gomod mod -json -output $(RELDIR)/$(PROJECT_NAME)-sbom.cdx.json .
	@cd $(RELDIR) && assets=$$(find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -printf '%f\n' | sort) && printf '%s\n' "$$assets" | xargs -r sha256sum > sha256.txt && printf '%s\n' "$$assets" | xargs -r sha512sum > sha512.txt
	@echo "Production artifacts complete: $(RELDIR)/"

# =============================================================================
# DOCKER - Build the host-platform image locally (no push)
# =============================================================================
docker:
	@docker buildx build --load -f docker/build-helper.Dockerfile -t $(BUILD_HELPER_IMAGE) .
	@mkdir -p "$(PROJECT_TMP_DIR)/docker"
	@docker image inspect $(BUILD_HELPER_IMAGE) --format '{{.Id}}' > "$(PROJECT_TMP_DIR)/docker/build-helper-image-id"
	@chmod 600 "$(PROJECT_TMP_DIR)/docker/build-helper-image-id"
	@echo "Built restricted helper $(BUILD_HELPER_IMAGE) as $$(cat "$(PROJECT_TMP_DIR)/docker/build-helper-image-id")"
	@echo "Building Docker images $(VERSION), devel, and latest-aio..."
	@docker buildx version > /dev/null 2>&1 || (echo "docker buildx required" && exit 1)
	@docker buildx build --builder default \
		-f docker/Dockerfile \
		--load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t $(REGISTRY):$(VERSION) \
		-t $(REGISTRY):latest \
		.
	@docker buildx build --builder default \
		-f docker/Dockerfile.dev \
		--load \
		--build-arg VERSION="devel" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t $(REGISTRY):devel \
		.
	@docker buildx build --builder default \
		-f docker/Dockerfile.aio \
		--load \
		--build-arg VERSION="$(VERSION)" \
		--build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" \
		--build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t $(REGISTRY):latest-aio \
		.
	@tests/image.sh $(REGISTRY):$(VERSION)
	@tests/image.sh $(REGISTRY):devel
	@tests/image.sh $(REGISTRY):latest-aio
	@echo "Docker builds and image checks complete for $(REGISTRY):$(VERSION), devel, and latest-aio"

# =============================================================================
# TEST - Run all tests with coverage enforcement (via Docker)
# =============================================================================
ifeq ($(E2E_ONLY),1)
test:
	@bash ./tests/e2e.sh
else
test:
	@mkdir -p $(GO_CACHE) $(GO_BUILD)
	@set -eu; \
	TEST_NETWORK="$(TEST_NETWORK)"; NETWORK_CREATED=0; \
	if ! docker network inspect "$$TEST_NETWORK" >/dev/null 2>&1; then docker network create --driver bridge "$$TEST_NETWORK" >/dev/null; NETWORK_CREATED=1; fi; \
	cleanup_test_network() { \
		if [ "$$NETWORK_CREATED" -ne 1 ] || ! docker network inspect "$$TEST_NETWORK" >/dev/null 2>&1; then return 0; fi; \
		attempt=0; \
		while [ "$$attempt" -lt 30 ]; do \
			if docker network rm "$$TEST_NETWORK" >/dev/null 2>&1; then return 0; fi; \
			if ! docker network inspect "$$TEST_NETWORK" >/dev/null 2>&1; then return 0; fi; \
			attempt=$$((attempt + 1)); sleep 1; \
		done; \
		echo "ERROR: could not remove test network $$TEST_NETWORK after waiting for container cleanup" >&2; return 1; \
	}; \
	trap cleanup_test_network EXIT INT TERM; export TEST_NETWORK; \
	echo "Running tests with coverage..."; \
	$(GO_TEST_DOCKER) sh -c 'COVERAGE_DETAILS="$(if $(COVERAGE_DETAILS),$(COVERAGE_DETAILS),0)"; export COVERAGE_DETAILS; set -eu; \
		TMPBASE="/tmp/$(PROJECT_ORG)/$(INTERNAL_NAME)/runs"; \
		mkdir -p "$$TMPBASE"; \
		chmod 711 "/tmp/$(PROJECT_ORG)" "/tmp/$(PROJECT_ORG)/$(INTERNAL_NAME)" "$$TMPBASE"; \
		TEST_TMPDIR=$$(mktemp -d "$$TMPBASE/$(INTERNAL_NAME)-XXXXXX"); \
		chmod 700 "$$TEST_TMPDIR"; \
		TMPDIR="$$TEST_TMPDIR"; export TMPDIR; \
		COVDIR=$$(mktemp -d "$$TEST_TMPDIR/coverage-XXXXXX"); \
		mkdir -p "$$COVDIR/data"; \
		chmod 700 "$$COVDIR"; \
		cleanup_test_dirs() { if [ -d "$$TEST_TMPDIR" ]; then rm -r -- "$$TEST_TMPDIR"; fi; if [ -d "$$COVDIR" ]; then rm -r -- "$$COVDIR"; fi; }; \
		trap cleanup_test_dirs EXIT INT TERM; \
		go mod download; \
		./scripts/verify-licenses.sh; \
		./scripts/verify-generated-api.sh; \
		go vet ./...; \
		staticcheck ./...; \
		GOMEMLIMIT=4GiB govulncheck ./...; \
		SCRIPT_LINT_TARGETS="tests/*.sh scripts/*.sh docker/rootfs/usr/local/bin/entrypoint.sh docker/rootfs-aio/usr/local/bin/entrypoint.sh"; \
		shellcheck $$SCRIPT_LINT_TARGETS; \
		shfmt -d -i 2 -ci $$SCRIPT_LINT_TARGETS; \
		go test -timeout=30m -p 1 -cover ./... -args -test.gocoverdir="$$COVDIR/data"; \
		go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out"; \
		COVERAGE=$$(go tool cover -func="$$COVDIR/coverage.out" | awk '\''$$1 == "total:" { count++; value=$$3; sub(/%$$/, "", value) } END { if (count != 1 || value !~ /^[0-9]+([.][0-9]+)?$$/) exit 1; print value }'\'') || { echo "ERROR: Missing or invalid total coverage row" >&2; exit 1; }; \
		echo "Coverage: $$COVERAGE%"; \
		if [ "$${COVERAGE_DETAILS:-0}" = 1 ]; then go tool cover -func="$$COVDIR/coverage.out" | awk -F '\''\t'\'' '\''NF >= 2 { value=$$NF; sub(/%$$/, "", value); if ($$1 ~ /src\/(app|server|cli|graphql)\// && value+0 < 60 && count < 160) { print; count++ } }'\''; fi; \
		if ! awk -v coverage="$$COVERAGE" '\''BEGIN { exit !(coverage >= 60) }'\''; then \
			echo "ERROR: Coverage is $$COVERAGE%, must be >= 60%" >&2; exit 1; \
		fi; \
		echo "Tests complete - Coverage: $$COVERAGE% (>= 60% required)"'; \
	echo "Running the binary checks (start, --help, --version, CLI)..."; \
	./tests/run_tests.sh
endif

# =============================================================================
# CLEAN - Remove build artifacts
# =============================================================================
clean:
	@if [ -d "$(BINDIR)" ]; then rm -r -- "$(BINDIR)"; fi
	@if [ -d "$(RELDIR)" ]; then rm -r -- "$(RELDIR)"; fi

help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all supported platforms to $(BINDIR)/"
	@echo "  release  Production binaries and checksums to $(RELDIR)/ (no publishing)"
	@echo "  docker   Host-platform container image (no push)"
	@echo "  test     Lint, vulnerability scan, coverage tests, and binary checks"
	@echo "  clean    Remove $(BINDIR)/ and $(RELDIR)/"
	@echo "  help     Show this list"
