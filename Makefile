GOLANGCI_LINT_VERSION := v2.16.0
SQLC_VERSION := v1.32.0

# Ignore any local go.work, so this module is always checked on its own.
export GOWORK := off

DEV_COMPOSE = docker compose -f deploy/oss/docker-compose.dev.yml

# Build the tools with this module's Go version: golangci-lint refuses to lint code
# that targets a newer Go than the one it was built with.
GO_TOOL = GOTOOLCHAIN=$$(go env GOVERSION) go run

.PHONY: check vet lint boundaries test-race fmt sqlc dev-up dev-down

check: vet lint boundaries test-race

vet:
	go vet ./...

lint:
	$(GO_TOOL) github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

# Fails if the runtime plane reaches Postgres through any chain of imports.
boundaries:
	@deps=$$(go list -deps ./cmd/ztg-runtime ./pkg/app/runtime ./internal/proxy) || exit 1; \
	bad=$$(echo "$$deps" | grep -E '^github.com/(authreins/ztg/internal/store/postgres|jackc/pgx)'); \
	if [ -n "$$bad" ]; then echo "runtime plane must not depend on Postgres:"; echo "$$bad"; exit 1; fi

test-race:
	go test -race -count=1 ./...

fmt:
	go fmt ./...

sqlc:
	$(GO_TOOL) github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION) generate

dev-up:
	$(DEV_COMPOSE) up -d --wait

# Keeps the data volumes.
dev-down:
	$(DEV_COMPOSE) down
