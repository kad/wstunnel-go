# Makefile for wstunnel-go

# Variables
GO_VERSION ?= 1.27.2
APP_NAME ?= wstunnel-go
BIN_DIR ?= ./bin
GO_BUILD_LDFLAGS ?= -ldflags="-s -w"
# Keep in sync with .github/workflows/{ci,release}.yml so local lint matches CI.
GOLANGCI_LINT_VERSION ?= v2.16.0
# The vendor ID of the RADIUS attributes, see docs/RADIUS.md.
RADIUS_VENDOR_ID ?= 16080443
RADIUS_LDFLAGS = -s -w -X github.com/kad/wstunnel-go/internal/wstvsa.defaultVendorID=$(RADIUS_VENDOR_ID)

.PHONY: all
all: build ## Build the application (default)

.PHONY: build
build: ## Build the binary
	@echo "Building $(APP_NAME)..."
	@mkdir -p $(BIN_DIR)
	go build $(GO_BUILD_LDFLAGS) -o $(BIN_DIR)/$(APP_NAME) ./cmd/$(APP_NAME)

.PHONY: test
test: ## Run tests
	@echo "Running tests..."
	go test -v -race ./...

.PHONY: build-radius
build-radius: ## Build the binary with RADIUS support
	@echo "Building $(APP_NAME) with RADIUS..."
	@mkdir -p $(BIN_DIR)
	go build -tags radius -ldflags="$(RADIUS_LDFLAGS)" -o $(BIN_DIR)/$(APP_NAME) ./cmd/$(APP_NAME)

.PHONY: vet-radius
vet-radius: ## Run go vet with the radius build tag
	go vet -tags radius ./...

.PHONY: test-radius
test-radius: ## Run tests with the radius build tag
	go test -race -tags radius ./...

.PHONY: lint-radius
lint-radius: ## Run linter with the radius build tag
	@golangci-lint run --build-tags radius ./...

.PHONY: build-ldap
build-ldap: ## Build the binary with LDAP support
	@echo "Building $(APP_NAME) with LDAP..."
	@mkdir -p $(BIN_DIR)
	go build -tags ldap $(GO_BUILD_LDFLAGS) -o $(BIN_DIR)/$(APP_NAME) ./cmd/$(APP_NAME)

.PHONY: vet-ldap
vet-ldap: ## Run go vet with the ldap build tag
	go vet -tags ldap ./...

.PHONY: test-ldap
test-ldap: ## Run tests with the ldap build tag
	go test -race -tags ldap ./...

.PHONY: lint-ldap
lint-ldap: ## Run linter with the ldap build tag
	@golangci-lint run --build-tags ldap ./...

.PHONY: test-interop
test-interop: build ## Run interoperability tests with original Rust wstunnel
	@echo "Running interoperability tests..."
	go test -v ./tests/tester/...

.PHONY: lint
lint: ## Run linter (root module)
	@echo "Running golangci-lint..."
	@golangci-lint run ./...

.PHONY: lint-caddy
lint-caddy: ## Run linter on the pkg/caddy module
	@echo "Running golangci-lint (pkg/caddy)..."
	@cd pkg/caddy && golangci-lint run ./...

.PHONY: test-caddy
test-caddy: ## Run tests for the pkg/caddy module
	@echo "Running tests (pkg/caddy)..."
	cd pkg/caddy && go test -race ./...

.PHONY: tidy-caddy
tidy-caddy: ## Tidy the pkg/caddy module
	@echo "Tidying pkg/caddy module..."
	cd pkg/caddy && go mod tidy

.PHONY: check-all
check-all: fmt build vet lint lint-caddy test test-caddy ## Full pre-commit cycle across BOTH modules

.PHONY: install-tools
install-tools: ## Install development tools (golangci-lint, goreleaser)
	@echo "Installing development tools..."
	# The /v2 module path is required: the v1 path resolves to v1.64.8, which is a
	# major-version downgrade from the version CI runs.
	# Installing from source (rather than a prebuilt release) links golangci-lint
	# against the local Go toolchain, so it can always read the standard library's
	# export data. A prebuilt binary built with an older Go fails with
	# "export data version N is greater than maximum supported version M".
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	go install github.com/goreleaser/goreleaser/v2@latest

.PHONY: vet
vet: ## Run go vet
	@echo "Running go vet..."
	go vet ./...

.PHONY: fmt
fmt: ## Run go fmt
	@echo "Running go fmt..."
	go fmt ./...

.PHONY: tidy
tidy: ## Run go mod tidy
	@echo "Tidying go modules..."
	go mod tidy

# The root module and pkg/caddy are separate modules, and pkg/caddy replaces the
# root with the local checkout, so a bump in one must be tidied in the other.
# Only direct requirements are moved to their latest release: the indirect ones
# follow through the module graph. `go get -u` would also push indirect packages
# ahead of what Caddy compiles against (see the cel-go note in dependabot.yml).
# Requirements pinned to a pseudo-version (gvisor) are left alone: the newest
# commit of such a repository may not build, so bump those by hand.
#
# The listing is captured on its own so a failing `go list` stops the target,
# instead of `go get` running with no arguments (which, in pkg/caddy, would
# target the current package and upgrade nothing).
UPGRADE_DIRECT_DEPS = list=$$(go list -m -f '{{if and (not .Main) (not .Indirect) (ne .Path "github.com/kad/wstunnel-go")}}{{.Path}} {{.Version}}{{end}}' all) || exit 1; \
	deps=$$(printf '%s\n' "$$list" | grep -Ev ' v[0-9][^ ]*-[0-9]{14}-[0-9a-f]{12}$$' | awk '{print $$1 "@latest"}'); \
	[ -n "$$deps" ] || { echo "update-deps: no direct dependencies found" >&2; exit 1; }; \
	go get $$deps

.PHONY: update-deps
update-deps: ## Update direct dependencies of BOTH modules to the latest releases, then tidy and build
	@echo "Updating dependencies (root)..."
	@$(UPGRADE_DIRECT_DEPS)
	go mod tidy
	@echo "Updating dependencies (pkg/caddy)..."
	@# The root bump makes pkg/caddy's go.mod stale, and go get refuses to run on it.
	$(MAKE) tidy-caddy
	@cd pkg/caddy && $(UPGRADE_DIRECT_DEPS)
	$(MAKE) tidy-caddy
	go build ./...
	cd pkg/caddy && go build ./...
	@git diff --stat -- go.mod go.sum pkg/caddy/go.mod pkg/caddy/go.sum

.PHONY: verify
verify: ## Run go mod verify
	@echo "Verifying go modules..."
	go mod verify


.PHONY: build-caddy
build-caddy: ## Build Caddy with wstunnel-go module
	@echo "Building Caddy with wstunnel-go module..."
	cd pkg/caddy && xcaddy build --with github.com/kad/wstunnel-go/pkg/caddy=$(CURDIR)/pkg/caddy --with github.com/kad/wstunnel-go=$(CURDIR)

.PHONY: build-caddy-radius
build-caddy-radius: ## Build Caddy with the wstunnel-go module and RADIUS support
	@echo "Building Caddy with wstunnel-go module and RADIUS..."
	cd pkg/caddy && XCADDY_GO_BUILD_FLAGS="-ldflags='$(RADIUS_LDFLAGS)'" xcaddy build --with github.com/kad/wstunnel-go/pkg/caddy=$(CURDIR)/pkg/caddy --with github.com/kad/wstunnel-go=$(CURDIR) --with github.com/kad/wstunnel-go/pkg/auth/radius

.PHONY: build-caddy-ldap
build-caddy-ldap: ## Build Caddy with the wstunnel-go module and LDAP support
	@echo "Building Caddy with wstunnel-go module and LDAP..."
	cd pkg/caddy && xcaddy build --with github.com/kad/wstunnel-go/pkg/caddy=$(CURDIR)/pkg/caddy --with github.com/kad/wstunnel-go=$(CURDIR) --with github.com/kad/wstunnel-go/pkg/auth/ldap

.PHONY: test-ldap-interop
test-ldap-interop: build-caddy-ldap ## Run the LDAP tests against OpenLDAP and lldap containers
	WST_CADDY_BIN=$(CURDIR)/pkg/caddy/caddy tests/ldap/run.sh go test -count=1 -v -tags ldap -run 'TestDirectory|TestLDAP' ./pkg/auth/ldap/ ./tests/tester/

.PHONY: check-caddy
check-caddy: build-caddy ## Check if Caddy module is correctly registered
	./pkg/caddy/caddy list-modules | grep wstunnel

.PHONY: test-caddy-interop
test-caddy-interop: build build-caddy ## Run the tun namespace tests against a real Caddy build
	@echo "Running tun tests against Caddy..."
	WST_CADDY_BIN=$(CURDIR)/pkg/caddy/caddy go test -count=1 -v -run 'TestTunNetns/Go-Caddy' ./tests/tester/

.PHONY: build-radius-debug
build-radius-debug: ## Build the RADIUS server for trying out logins and accounting
	@mkdir -p $(BIN_DIR)
	go build -ldflags="$(RADIUS_LDFLAGS)" -o $(BIN_DIR)/radius-debug ./cmd/radius-debug

.PHONY: radius-dictionary
radius-dictionary: ## Write the FreeRADIUS dictionary for RADIUS_VENDOR_ID
	@mkdir -p $(BIN_DIR)
	sed 's/@VENDOR_ID@/$(RADIUS_VENDOR_ID)/' docs/radius/dictionary.wstunnel.in > $(BIN_DIR)/dictionary.wstunnel

.PHONY: test-radius-interop
test-radius-interop: build-caddy-radius ## Run the RADIUS end-to-end tests, Caddy included
	WST_CADDY_BIN=$(CURDIR)/pkg/caddy/caddy go test -count=1 -v -run 'TestRadius' ./tests/tester/

# A remote "xcaddy build" ignores the replace directive in pkg/caddy/go.mod and
# takes the root module version written there, so a new release commits its own
# version into that file first and tags that commit. Only that case has a commit
# to push with its tags: a backfill must not publish what the current branch holds.
.PHONY: tag
tag: export VERSION := $(VERSION)
tag: ## Set the root version in pkg/caddy, commit, and create both tags (e.g., make tag VERSION=0.0.4)
	@set -eu; \
	version="$${VERSION#v}"; \
	if ! printf '%s\n' "$$version" | grep -Eq '^(0|1)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$'; then \
		echo "Error: VERSION must be a stable v0 or v1 release (e.g., 0.0.4 or v0.0.4)" >&2; \
		exit 1; \
	fi; \
	root="v$$version"; \
	caddy="pkg/caddy/v$$version"; \
	if git show-ref --verify --quiet "refs/tags/$$root"; then \
		commit=$$(git rev-parse --verify "refs/tags/$$root^{commit}"); \
	else \
		if ! git show-ref --verify --quiet "refs/tags/$$caddy"; then \
			if ! git diff --quiet HEAD -- pkg/caddy/go.mod; then \
				echo "Error: pkg/caddy/go.mod has uncommitted changes; no tags changed" >&2; \
				exit 1; \
			fi; \
			go mod edit -require="github.com/kad/wstunnel-go@$$root" pkg/caddy/go.mod; \
			if ! git diff --quiet HEAD -- pkg/caddy/go.mod; then \
				git commit -q -m "build(release): require wstunnel-go $$root in pkg/caddy" pkg/caddy/go.mod; \
			fi; \
		fi; \
		commit=$$(git rev-parse --verify HEAD); \
	fi; \
	for tag in "$$root" "$$caddy"; do \
		if git show-ref --verify --quiet "refs/tags/$$tag"; then \
			existing=$$(git rev-parse --verify "refs/tags/$$tag^{commit}"); \
			if [ "$$existing" != "$$commit" ]; then \
				echo "Error: $$tag points to a different commit; no tags changed" >&2; \
				exit 1; \
			fi; \
		fi; \
	done; \
	for tag in "$$root" "$$caddy"; do \
		if git show-ref --verify --quiet "refs/tags/$$tag"; then \
			echo "Keeping existing tag $$tag"; \
		else \
			git tag -a "$$tag" "$$commit" -m "Release $$tag"; \
		fi; \
	done; \
	echo "Prepared $$root and $$caddy at $$commit"; \
	head=""; if [ "$$commit" = "$$(git rev-parse HEAD)" ]; then head="HEAD "; fi; \
	echo "To publish: git push --atomic origin $${head}refs/tags/$$root refs/tags/$$caddy"

.PHONY: clean
clean: ## Clean build artifacts
	@echo "Cleaning up..."
	go clean
	rm -rf $(BIN_DIR)

.PHONY: goreleaser-test
goreleaser-test: ## Test Goreleaser configuration locally
	@echo "Testing Goreleaser configuration locally..."
	goreleaser release --snapshot --skip=publish --clean

.PHONY: help
help: ## Display this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'
