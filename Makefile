# Makefile for portscan
# Targets:
#   make           # build
#   make fmt       # gofmt -w on all Go files
#   make fmt-check # fail if any file needs gofmt
#   make vet       # go vet ./...
#   make lint      # golangci-lint run if installed, else go vet
#   make test      # go test -race ./...
#   make build     # go build -o bin/portscan ./cmd/portscan
#   make verify    # full pipeline: vet + fmt-check + lint + test
#   make clean     # rm bin/

GO       ?= go
BIN_DIR  := bin
BINARY   := portscan
PKGS     := ./...

.PHONY: all build fmt fmt-check vet lint test verify clean

all: build

build:
	$(GO) build -o $(BIN_DIR)/$(BINARY) ./cmd/portscan

fmt:
	gofmt -w .

fmt-check:
	@diff=$$(gofmt -l .); \
	if [ -n "$$diff" ]; then \
		echo "gofmt issues in:"; echo "$$diff"; exit 1; \
	fi

vet:
	$(GO) vet $(PKGS)

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo "golangci-lint not installed; falling back to go vet"; \
		$(GO) vet $(PKGS); \
	fi

test:
	$(GO) test -race $(PKGS)

verify: vet fmt-check lint test

clean:
	rm -rf $(BIN_DIR)
