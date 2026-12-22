VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -X main.commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

.PHONY: build clean test docker install build-linux build-linux-arm64 build-all

# Build for current platform
build:
	go build -ldflags "$(LDFLAGS)" -tags "with_quic with_utls with_wireguard with_acme with_clash_api" -o snode ./cmd/xboard-node
	go build -ldflags "$(LDFLAGS)" -o sctl ./cmd/xbctl

# Build for Linux amd64
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -tags "with_quic with_utls with_wireguard with_acme with_clash_api" -o snode-linux-amd64 ./cmd/xboard-node
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o sctl-linux-amd64 ./cmd/xbctl

# Build for Linux arm64
build-linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -tags "with_quic with_utls with_wireguard with_acme with_clash_api" -o snode-linux-arm64 ./cmd/xboard-node
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o sctl-linux-arm64 ./cmd/xbctl

# Build all platforms
build-all: build-linux build-linux-arm64

# Run tests
test:
	go test -v -race -count=1 ./...

# Clean build artifacts
clean:
	rm -f snode sctl snode-linux-* sctl-linux-* xboard-node xbctl xboard-node-linux-* xbctl-linux-*

# Build Docker image
docker:
	docker build -t snode:$(VERSION) -t snode:latest .

# Install to system (single node, legacy compat)
install: build
	@if [ -f /usr/local/bin/snode ]; then sudo cp -a /usr/local/bin/snode /usr/local/bin/snode.prev; echo "Previous snode backed up to /usr/local/bin/snode.prev"; fi
	@if [ -f /usr/local/bin/sctl ]; then sudo cp -a /usr/local/bin/sctl /usr/local/bin/sctl.prev; echo "Previous sctl backed up to /usr/local/bin/sctl.prev"; fi
	sudo cp snode /usr/local/bin/
	sudo cp sctl /usr/local/bin/
	sudo mkdir -p /etc/snode
	@if [ ! -f /etc/snode/config.yml ]; then \
		sudo cp config.yml.example /etc/snode/config.yml; \
		sudo chmod 600 /etc/snode/config.yml; \
		echo "Config copied to /etc/snode/config.yml (0600) - please edit it"; \
	fi
