#!/usr/bin/env bash
# Builds the arm64 macOS archive into dist/. Runs on an Intel runner, so none
# of what is built here can be run.
set -euo pipefail

target=aarch64-apple-darwin
export MACOSX_DEPLOYMENT_TARGET=11.0

# the hardened runtime makes dyld ignore DYLD_INSERT_LIBRARIES
sign() {
    codesign --force --options runtime --sign - "$1"
}

check() {
    local archs libraries signature
    archs=$(lipo -archs "$1")
    if [[ $archs != arm64 ]]; then
        echo "$1 is built for $archs" >&2
        exit 1
    fi

    libraries=$(otool -L "$1" | tail -n +2 | awk '{print $1}')
    if grep -v -E '^(/usr/lib/|/System/)' <<<"$libraries"; then
        echo "$1 loads libraries from outside of the system" >&2
        exit 1
    fi

    codesign --verify --strict "$1"
    signature=$(codesign --display --verbose=4 "$1" 2>&1)
    if ! grep -q -E 'flags=0x[0-9a-f]+\([^)]*runtime' <<<"$signature"; then
        echo "$1 is not signed with the hardened runtime" >&2
        exit 1
    fi
}

rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --target "$target"
cargo build --release --locked --features yubikey --target "$target"

for bin in rbw rbw-agent; do
    path=target/$target/release/$bin
    sign "$path"
    check "$path"
done
grep -q -a -F "$RBW_AGENT_PATH" "target/$target/release/rbw"

extra=$(mktemp -d)
.github/release/pinentry-mac.sh "$extra"
app=$extra/libexec/rbw/pinentry-mac.app
sign "$app"
codesign --verify --strict --deep "$app"
check "$app/Contents/MacOS/pinentry-mac"

.github/release/package.sh "$target" "$extra"
