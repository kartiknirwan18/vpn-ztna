.PHONY: dev test test-net e2e lint proto sqlc build

BUF ?= buf
SQLC ?= sqlc

build:
	go build ./...

dev:
	docker compose -f deploy/docker-compose.yml up --build

test:
	go test -race ./...

test-net:
	go test -race -tags=e2e ./test/e2e/...

e2e:
	go test -race -tags=integration ./internal/store/...

lint:
	@gofmt_out=$$(gofmt -l .); if [ -n "$$gofmt_out" ]; then echo "gofmt needed on:"; echo "$$gofmt_out"; exit 1; fi
	go vet ./...
	staticcheck ./...
	govulncheck ./...
	$(BUF) lint
	go run scripts/check_licenses.go

proto:
	$(BUF) generate

sqlc:
	$(SQLC) generate
