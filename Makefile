# AgentGuard build targets. On Windows without make, use scripts/build.ps1.
#
#   make build              build ./agentguard for this machine
#   make check              gofmt, go vet, tests and the race detector
#   make dist VERSION=1.1.0 release archives, checksums and npm package in dist/
#
# The version is embedded at link time; "agentguard version" prints it.

VERSION   ?= 1.1.0
MODULE    := github.com/NamanSharma2112/AgentGuard
# -s -w drop debug symbols (smaller binaries); -X sets the version string.
LDFLAGS   := -s -w -X $(MODULE)/internal/cli.version=$(VERSION)
# -trimpath keeps the build machine's directory names out of the binary.
BUILD     := go build -trimpath -ldflags "$(LDFLAGS)"
DIST      := dist

.PHONY: build test race vet fmt check dist clean

build:
	$(BUILD) -o agentguard ./cmd/agentguard

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

# Fails, listing the files, if any file is not gofmt-formatted.
fmt:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then echo "not gofmt-formatted:"; echo "$$unformatted"; exit 1; fi

check: fmt vet test race

# Archives for Linux, macOS and Windows on amd64 and arm64, SHA256SUMS,
# checksums.json and a staged npm package. See scripts/release/main.go.
dist:
	rm -rf $(DIST)
	go run ./scripts/release -version $(VERSION) -out $(DIST)

clean:
	rm -rf $(DIST) agentguard agentguard.exe
