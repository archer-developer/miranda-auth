BINARY := miranda-auth
CMD := ./cmd/miranda-auth
# Lint tools: the ones `make tools` installed into $(go env GOPATH)/bin
# when present (that directory is often not on PATH), else from PATH.
TOOLS_BIN := $(shell go env GOPATH)/bin
GOIMPORTS := $(or $(wildcard $(TOOLS_BIN)/goimports),goimports)
GOLANGCI_LINT := $(or $(wildcard $(TOOLS_BIN)/golangci-lint),golangci-lint)

.PHONY: build hashpw run fmt lint test check tools deploy

build:
	CGO_ENABLED=0 go build -o $(BINARY) $(CMD)

hashpw:
	CGO_ENABLED=0 go build -o hashpw ./cmd/hashpw

run: build
	./$(BINARY)

fmt:
	gofmt -w .
	$(GOIMPORTS) -w .

lint:
	$(GOLANGCI_LINT) run ./...

test:
	go test ./... -race

check: fmt lint test

tools:
	go install golang.org/x/tools/cmd/goimports@latest
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

deploy:
	./scripts/deploy.sh
