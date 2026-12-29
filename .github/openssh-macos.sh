#!/usr/bin/env bash
# Installs OpenSSH into /usr/local for the tests. The sshd of macOS only starts
# sessions as root, so they would skip. Homebrew has no binaries for the Intel
# runners, and builds everything that OpenSSH depends on, for an hour.
set -euo pipefail

version=10.6p2
sha256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
url=https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$version.tar.gz

prefix=/usr/local
work=$(mktemp -d)
cd "$work"
curl --fail --silent --show-error --location --retry 3 \
    --proto '=https' --proto-redir '=https' --output openssh.tar.gz "$url"
echo "$sha256  openssh.tar.gz" | shasum -a 256 -c -
tar -xf openssh.tar.gz

cd "openssh-$version"
# already on the runners
openssl=$(brew --prefix openssl@3)
# nobody can change /var/empty on macos, and the installation tries to
./configure --prefix="$prefix" --sysconfdir="$prefix/etc/ssh" \
    --with-privsep-path="$prefix/var/empty" --with-ssl-dir="$openssl"
make -j "$(sysctl -n hw.ncpu)"
sudo make install-nokeys
"$prefix/bin/ssh" -V
