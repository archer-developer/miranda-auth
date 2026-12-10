BINARY := miranda-auth
CMD := ./cmd/miranda-auth

.PHONY: build hashpw run fmt lint test check tools deploy

build:
	CGO_ENABLED=0 go build -o $(BINARY) $(CMD)

hashpw:
	CGO_ENABLED=0 go build -o hashpw ./cmd/hashpw

run: build
	./$(BINARY)

fmt:
	gofmt -w .
	goimports -w .

lint:
	golangci-lint run ./...

test:
	go test ./... -race

check: fmt lint test

tools:
	go install golang.org/x/tools/cmd/goimports@latest
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

deploy:
	./scripts/deploy.sh
