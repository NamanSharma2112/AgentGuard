# AgentGuard build targets. On Windows without make, use scripts/build.ps1.
#
#   make build              build ./agentguard for this machine
#   make check              gofmt, go vet, tests and the race detector
#   make dist VERSION=1.0.0 cross-compile release binaries into dist/
#
# The version is embedded at link time; "agentguard version" prints it.

VERSION   ?= 1.0.0
MODULE    := github.com/NamanSharma2112/AgentGuard
# -s -w drop debug symbols (smaller binaries); -X sets the version string.
LDFLAGS   := -s -w -X $(MODULE)/internal/cli.version=$(VERSION)
# -trimpath keeps the build machine's directory names out of the binary.
BUILD     := go build -trimpath -ldflags "$(LDFLAGS)"
PLATFORMS := windows/amd64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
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

# Static binaries (CGO_ENABLED=0) need no C library on the target machine.
dist:
	@rm -rf $(DIST) && mkdir -p $(DIST)
	@for platform in $(PLATFORMS); do \
		os=$${platform%/*}; arch=$${platform#*/}; ext=; \
		[ "$$os" = windows ] && ext=.exe; \
		out=$(DIST)/agentguard-$(VERSION)-$$os-$$arch$$ext; \
		echo "building $$out"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(BUILD) -o $$out ./cmd/agentguard || exit 1; \
	done
	@cd $(DIST) && if command -v sha256sum >/dev/null; then sha256sum agentguard-*; \
		else shasum -a 256 agentguard-*; fi > SHA256SUMS
	@echo "checksums in $(DIST)/SHA256SUMS"

clean:
	rm -rf $(DIST) agentguard agentguard.exe
