#!/bin/sh
# Runs clippy for macOS on any host. Clippy never links, so C and Objective-C
# dependencies are replaced with empty objects and no Apple SDK is needed. The
# C code in nokey-macos-sys is therefore not checked: only a Mac compiles it.
#
# Usage: lint-macos.sh [extra cargo clippy arguments]
set -eu

target=aarch64-apple-darwin
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

# A target directory of its own keeps the empty objects out of real builds.
export CARGO_TARGET_DIR="$root/target/lint-macos"
stubs="$CARGO_TARGET_DIR/stubs"
mkdir -p "$stubs"

cat >"$stubs/cc" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do
	if [ "$1" = -o ]; then : >"$2"; exit 0; fi
	shift
done
EOF
cat >"$stubs/ar" <<'EOF'
#!/bin/sh
for arg in "$@"; do
	case "$arg" in *.a) printf '!<arch>\n' >"$arg" ;; esac
done
EOF
chmod +x "$stubs/cc" "$stubs/ar"

export CC_aarch64_apple_darwin="$stubs/cc"
export AR_aarch64_apple_darwin="$stubs/ar"
export SDKROOT="$stubs"

rustup target add "$target"
exec cargo clippy --workspace --all-targets --locked --target "$target" "$@" -- -D warnings
