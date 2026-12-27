#!/usr/bin/env bash
# Builds the static Linux archive into dist/.
set -euo pipefail

target=x86_64-unknown-linux-musl

rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --target "$target"
TARGET_CC=clang-18 TARGET_AR=llvm-ar-18 \
    cargo build --release --locked --target "$target"

for bin in rbw rbw-agent; do
    path=target/$target/release/$bin
    segments=$(readelf --wide --program-headers "$path")
    dynamic=$(readelf --wide --dynamic "$path")
    # a static binary has no interpreter and needs no shared libraries
    if grep -q INTERP <<<"$segments" || grep -q NEEDED <<<"$dynamic"; then
        echo "$path is not statically linked" >&2
        exit 1
    fi
done
grep -q -a -F "$RBW_AGENT_PATH" "target/$target/release/rbw"

.github/release/package.sh "$target"
