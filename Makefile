VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X github.com/lvnnew/telehound/internal/version.Version=$(VERSION) \
	-X github.com/lvnnew/telehound/internal/version.Commit=$(COMMIT) \
	-X github.com/lvnnew/telehound/internal/version.Date=$(DATE)

.PHONY: build test lint vet fmt demo report clean

build:
	go build -ldflags "$(LDFLAGS)" -o bin/telehound ./cmd/telehound

test:
	go test ./...

lint:
	golangci-lint run ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(go list -f '{{.Dir}}' ./...)

demo: build
	./bin/telehound demo

report: build
	./bin/telehound report --snapshot examples/demo.json --html report.html

clean:
	rm -rf bin/ dist/
	rm -f report.html snapshot.json