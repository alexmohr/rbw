#!/usr/bin/env bash
# Usage: pinentry-mac.sh <directory>
#
# Builds an unsigned pinentry-mac.app for arm64 into <directory>/libexec/rbw,
# and puts the licenses of what it contains into <directory>/licenses.
#
# pinentry-mac is compiled directly instead of through its autotools build,
# because that would need autoconf and automake on top of these sources.
set -euo pipefail

mkdir -p "$1"
out=$(cd "$1" && pwd)

gpg_error_version=1.62
gpg_error_sha256=d83366a8b18ed79fcd8225bf5711bf7091edde40728b6a490b8ad0a7c012efd7
assuan_version=3.0.2
assuan_sha256=d2931cdad266e633510f9970e1a2f346055e351bb19f9b78912475b8074c36f6
pinentry_version=1.3.1.1
pinentry_sha256=ba929dd1c57b102fbfca12bc2d784be441498e7c82ee97a1231cbe03dcda7ae9

gpg_error_url=https://gnupg.org/ftp/gcrypt/libgpg-error/libgpg-error-$gpg_error_version.tar.bz2
assuan_url=https://gnupg.org/ftp/gcrypt/libassuan/libassuan-$assuan_version.tar.bz2
pinentry_url=https://github.com/GPGTools/pinentry/archive/refs/tags/v$pinentry_version.tar.gz

export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-11.0}
cc="clang -arch arm64"
jobs=$(sysctl -n hw.ncpu)

work=$(mktemp -d)
prefix=$work/prefix
mkdir "$work/downloads" "$work/src"

# fetch <url> <sha256> <file name>
fetch() {
    local file=$work/downloads/$3
    curl --fail --silent --show-error --location --retry 3 \
        --proto '=https' --proto-redir '=https' --output "$file" "$1"
    echo "$2  $file" | shasum -a 256 -c -
    tar -xf "$file" -C "$work/src"
}

fetch "$gpg_error_url" "$gpg_error_sha256" libgpg-error.tar.bz2
fetch "$assuan_url" "$assuan_sha256" libassuan.tar.bz2
fetch "$pinentry_url" "$pinentry_sha256" pinentry.tar.gz

# build_library <source directory> [<configure option>...]
build_library() {
    (
        cd "$work/src/$1"
        shift
        ./configure --build="$(clang -dumpmachine)" \
            --host=aarch64-apple-darwin --prefix="$prefix" \
            --disable-shared --enable-static --disable-doc \
            CC="$cc" CC_FOR_BUILD=clang "$@"
        make -j "$jobs"
        make install
    )
}

build_library "libgpg-error-$gpg_error_version" --disable-nls --disable-tests
build_library "libassuan-$assuan_version" \
    --with-libgpg-error-prefix="$prefix"

src=$work/src/pinentry-$pinentry_version
obj=$work/obj
mkdir "$obj"

# what configure would have found out on macos
cat >"$obj/config.h" <<CONFIG
#ifndef PINENTRY_CONFIG_H_INCLUDED
#define PINENTRY_CONFIG_H_INCLUDED
#define PACKAGE "pinentry"
#define PACKAGE_VERSION "$pinentry_version"
#define PACKAGE_BUGREPORT "https://bugs.gnupg.org"
#define VERSION "$pinentry_version"
#define HAVE_GETPAGESIZE 1
#define HAVE_LANGINFO_H 1
#define HAVE_LOCALE_H 1
#define HAVE_MLOCK 1
#define HAVE_MMAP 1
#define HAVE_SETEUID 1
#define HAVE_STAT 1
#define HAVE_STPCPY 1
#define HAVE_STRING_H 1
#define HAVE_UNISTD_H 1
#define HAVE_WCHAR_H 1
#define GPG_ERR_ENABLE_ERRNO_MACROS 1
#define GPG_ERR_ENABLE_GETTEXT_MACROS 1
#define GPG_ERR_SOURCE_DEFAULT GPG_ERR_SOURCE_PINENTRY
#endif
CONFIG

flags=(-O2 -fstack-protector-strong -DHAVE_CONFIG_H -I"$obj"
    -I"$prefix/include" -I"$src/secmem" -I"$src/pinentry")

for file in pinentry/pinentry.c pinentry/argparse.c \
    pinentry/password-cache.c secmem/secmem.c secmem/util.c; do
    $cc "${flags[@]}" -c "$src/$file" -o "$obj/$(basename "$file" .c).o"
done
for file in "$src"/macosx/*.m; do
    $cc "${flags[@]}" -fobjc-arc -c "$file" \
        -o "$obj/$(basename "$file" .m).o"
done

contents=$out/libexec/rbw/pinentry-mac.app/Contents
resources=$contents/Resources
mkdir -p "$contents/MacOS" "$resources/en.lproj" "$resources/de.lproj"

$cc "$obj"/*.o "$prefix/lib/libassuan.a" "$prefix/lib/libgpg-error.a" \
    -framework Cocoa -framework Security -o "$contents/MacOS/pinentry-mac"

for xib in Main Pinentry; do
    ibtool --compile "$resources/$xib.nib" "$src/macosx/$xib.xib"
done
for language in en de; do
    cp "$src/macosx/$language.strings" \
        "$resources/$language.lproj/Localizable.strings"
done
cp "$src/macosx/Icon.icns" "$resources/"

plist=$contents/Info.plist
cp "$src/macosx/Info.plist" "$plist"
plutil -replace BuildNumber -string 0 "$plist"
plutil -replace CommitHash -string - "$plist"
plutil -replace CFBundleVersion -string "$pinentry_version" "$plist"
plutil -replace CFBundleShortVersionString -string "$pinentry_version" "$plist"

licenses=$out/licenses
mkdir -p "$licenses"
cp "$src/COPYING" "$licenses/pinentry-mac.txt"
cp "$work/src/libassuan-$assuan_version/COPYING.LIB" \
    "$licenses/libassuan.txt"
cp "$work/src/libgpg-error-$gpg_error_version/COPYING.LIB" \
    "$licenses/libgpg-error.txt"
cat >"$licenses/sources.txt" <<SOURCES
pinentry-mac.app was built from these sources (sha256, url):
$pinentry_sha256  $pinentry_url
$assuan_sha256  $assuan_url
$gpg_error_sha256  $gpg_error_url
SOURCES
