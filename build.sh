#!/bin/sh
set -eu
if ! command -v cargo >/dev/null 2>&1 && [ -f "$HOME/.cargo/env" ]; then
    . "$HOME/.cargo/env"
fi
cd "$(dirname "$0")"
case ${1:-} in
    --amd64-v3)
        target=x86_64-unknown-linux-musl
        export CC_x86_64_unknown_linux_musl=musl-gcc
        export RUSTFLAGS="-C target-cpu=x86-64-v3"
        cargo build --release --locked --target "$target"
        artifact="${CARGO_TARGET_DIR:-target}/$target/release/XrayR"
        binary=${BINARY:-dist/XrayR-linux-amd64-v3}
        ;;
    '')
        cargo build --release --locked
        artifact="${CARGO_TARGET_DIR:-target}/release/XrayR"
        binary=${BINARY:-dist/XrayR}
        ;;
    *)
        echo "Usage: ./build.sh [--amd64-v3]" >&2
        exit 2
        ;;
esac
mkdir -p "$(dirname "$binary")"
install -m 0755 "$artifact" "$binary"
(cd "$(dirname "$binary")" && sha256sum "$(basename "$binary")" >"$(basename "$binary").sha256")
"$binary" version
