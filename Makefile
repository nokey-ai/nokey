VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

ifeq ($(OS),Windows_NT)
BIN := nokey.exe
else
BIN := nokey
endif

.PHONY: build test coverage lint lint-macos fmt fmt-check deny check install clean help

build:
	NOKEY_VERSION="$(VERSION)" NOKEY_COMMIT="$(COMMIT)" NOKEY_DATE="$(DATE)" cargo build --release --locked -p nokey-cli
	cp target/release/$(BIN) $(BIN)
ifeq ($(shell uname -s 2>/dev/null),Darwin)
	codesign -f -s "$${NOKEY_CODESIGN_IDENTITY:--}" --identifier com.nokey-ai.nokey $(BIN)
endif

test:
	cargo test --workspace --locked

# Coverage builds every remote provider: remote-aws-sm is off by default, so a
# default-feature run would leave its code out of the report entirely.
REMOTE_FEATURES := nokey-provider/remote-vault,nokey-provider/remote-aws-sm,nokey-cli/remote-vault,nokey-cli/remote-aws-sm

coverage:
	mkdir -p coverage
	cargo llvm-cov --workspace --locked --features $(REMOTE_FEATURES) --cobertura --output-path coverage/cobertura.xml

lint:
	cargo clippy --workspace --all-targets --locked -- -D warnings

# Works on any host; needs no Mac or Apple SDK.
lint-macos:
	scripts/lint-macos.sh

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

deny:
	cargo deny check

check: fmt-check lint test

install:
	NOKEY_VERSION="$(VERSION)" NOKEY_COMMIT="$(COMMIT)" NOKEY_DATE="$(DATE)" cargo install --locked --path crates/nokey-cli --force
ifeq ($(shell uname -s 2>/dev/null),Darwin)
	codesign -f -s "$${NOKEY_CODESIGN_IDENTITY:--}" --identifier com.nokey-ai.nokey "$${CARGO_INSTALL_ROOT:-$${CARGO_HOME:-$$HOME/.cargo}}/bin/nokey"
endif

clean:
	rm -f nokey nokey.exe && cargo clean

help: ## Show available targets
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  build      Build the release $(BIN) binary"
	@echo "  test       Run workspace tests"
	@echo "  coverage   Run workspace tests with coverage (requires cargo-llvm-cov)"
	@echo "  lint       Run clippy with warnings as errors"
	@echo "  lint-macos Run clippy on the macOS code from any host"
	@echo "  fmt        Format Rust source files"
	@echo "  fmt-check  Check Rust source formatting"
	@echo "  deny       Check advisories, licenses, bans, and sources (cargo-deny)"
	@echo "  check      Run fmt-check, lint, and test"
	@echo "  install    Install nokey via cargo install"
	@echo "  clean      Remove built binary and target artifacts"
	@echo "  help       Show this help message"
