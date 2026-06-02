BINARY=wcs
GO=go

.PHONY: build test lint vet clean all

all: build

build:
	$(GO) build -o $(BINARY) ./cmd/wcs

test:
	$(GO) test -v ./...

lint:
	golangci-lint run ./...

vet:
	$(GO) vet ./...

clean:
	rm -f $(BINARY)
