#!/usr/bin/env bash
# Usage: package.sh <target> [<directory with more files for the archive>]
set -euo pipefail

target=$1
extra=${2:-}

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
name=rbw-$version-$target
staging=$(mktemp -d)

mkdir -p "$staging/$name/bin" dist
cp "target/$target/release/rbw" "target/$target/release/rbw-agent" \
    "$staging/$name/bin/"
cp LICENSE README.md "$staging/$name/"
if [[ -n $extra ]]; then
    cp -R "$extra/." "$staging/$name/"
fi

# keeps the tar of macos from adding ._ files for extended attributes
COPYFILE_DISABLE=1 tar -czf "dist/$name.tar.gz" -C "$staging" "$name"
