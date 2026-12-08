VERSION ?= $(shell git describe --tags --match 'v[0-9]*.[0-9]*.[0-9]*' --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG = github.com/litobro/ad-hibp-audit/internal/version

.PHONY: windows test

windows:
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)" -o adhibp.exe ./cmd/adhibp

test:
	go test ./...
