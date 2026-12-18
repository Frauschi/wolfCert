#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compare the shared library's ABI with the last release and fail on a change
# that Makefile.am's -version-info does not account for.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

usage() {
    cat >&2 <<USAGE
usage: $0 [--wolfssl DIR] [<tag>]

Builds libwolfcert.so at <tag> (default: the last v* release tag before
HEAD) and from the working tree against the wolfSSL prefix DIR (default:
\$WOLFSSL_PREFIX), and compares the two with abidiff and their export
lists. Fails on a removed function before the next major version, and
unless Makefile.am's -version-info is the bump CONTRIBUTING.md asks for.
USAGE
    exit 2
}

wolfssl="${WOLFSSL_PREFIX:-}"
tag=""
while [ $# -gt 0 ]; do
    case "$1" in
        --wolfssl) [ $# -ge 2 ] || usage; wolfssl="$2"; shift 2 ;;
        -*) usage ;;
        *) [ -z "$tag" ] || usage; tag="$1"; shift ;;
    esac
done
[ -n "$wolfssl" ] || usage

if [ -z "$tag" ] && ! tag="$(git -C "$ROOT" describe --tags --abbrev=0 \
        --match 'v[0-9]*' --exclude '*-*' HEAD^)"; then
    echo "ERROR: no v* tag reachable from HEAD^; fetch the history and tags" >&2
    exit 1
fi
if ! git -C "$ROOT" rev-parse -q --verify "$tag^{commit}" >/dev/null; then
    echo "ERROR: $tag is not a commit" >&2
    exit 1
fi

tmp="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/check-abi.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
jobs="$(nproc 2>/dev/null || echo 2)"

# build <src> <dir>: install a debug shared library from <src> into <dir>.
build() {
    cmake -S "$1" -B "$2/build" -DWITH_WOLFSSL="$wolfssl" \
        -DCMAKE_BUILD_TYPE=None -DCMAKE_C_FLAGS="-g -Og" \
        -DCMAKE_INSTALL_PREFIX="$2/install" -DCMAKE_INSTALL_LIBDIR=lib \
        -DWOLFCERT_BUILD_SHARED=ON -DWOLFCERT_ENABLE_CLI=OFF \
        -DWOLFCERT_ENABLE_TESTS=OFF -DWOLFCERT_ENABLE_EXAMPLES=OFF \
        >"$2/log" 2>&1 \
        && cmake --build "$2/build" -j "$jobs" >>"$2/log" 2>&1 \
        && cmake --install "$2/build" >>"$2/log" 2>&1
}

# version_info <tree>: Makefile.am's -version-info as "C R A".
version_info() {
    sed -n 's/.*-version-info \([0-9]*\):\([0-9]*\):\([0-9]*\).*/\1 \2 \3/p' \
        "$1/Makefile.am"
}

# version_string <tree>: WOLFCERT_VERSION_STRING from wolfcert/version.h.
version_string() {
    sed -n 's/^#define WOLFCERT_VERSION_STRING "\(.*\)"$/\1/p' \
        "$1/wolfcert/version.h"
}

# exports <dir>: the library's exported symbols, sorted.
exports() {
    nm -D --defined-only "$1/install/lib/libwolfcert.so" \
        | awk 'NF == 3 {print $3}' | sort -u
}

# cmake_values <C> <R> <A>: the CMakeLists.txt values for -version-info C:R:A.
cmake_values() {
    echo "VERSION $(($1 - $3)).$3.$2, SOVERSION $(($1 - $3))," \
         "MACHO_COMPATIBILITY_VERSION $(($1 + 1)) and" \
         "MACHO_CURRENT_VERSION $(($1 + 1)).$2"
}

mkdir -p "$tmp/base/src" "$tmp/head"
git -C "$ROOT" archive "$tag" | tar -x -C "$tmp/base/src"
if ! build "$tmp/base/src" "$tmp/base"; then
    cat "$tmp/base/log"
    echo "ERROR: $tag does not build against $wolfssl" >&2
    exit 1
fi
if ! build "$ROOT" "$tmp/head"; then
    cat "$tmp/head/log"
    echo "ERROR: the working tree does not build" >&2
    exit 1
fi

read -r base_c base_r base_a <<<"$(version_info "$tmp/base/src")"
read -r head_c head_r head_a <<<"$(version_info "$ROOT")"
if [ -z "${base_a:-}" ] || [ -z "${head_a:-}" ]; then
    echo "ERROR: cannot read -version-info from Makefile.am" >&2
    exit 1
fi

# Status bits: 1 tool error, 2 usage error, 4 ABI change, 8 incompatible.
status=0
abidiff --ignore-soname --no-added-syms \
    --headers-dir1 "$tmp/base/install/include/wolfcert" \
    --headers-dir2 "$tmp/head/install/include/wolfcert" \
    "$tmp/base/install/lib/libwolfcert.so" \
    "$tmp/head/install/lib/libwolfcert.so" >"$tmp/abidiff.txt" || status=$?
if [ "$status" -ne 0 ] && [ "$status" -ne 4 ] && [ "$status" -ne 12 ]; then
    cat "$tmp/abidiff.txt"
    echo "ERROR: abidiff failed (status $status)" >&2
    exit 1
fi
exports "$tmp/base" >"$tmp/base/exports"
exports "$tmp/head" >"$tmp/head/exports"
comm -13 "$tmp/base/exports" "$tmp/head/exports" >"$tmp/added"
comm -23 "$tmp/base/exports" "$tmp/head/exports" >"$tmp/removed"

lt="$head_c:$head_r:$head_a"
base_ver="$(version_string "$tmp/base/src")"
head_ver="$(version_string "$ROOT")"
if [ -s "$tmp/removed" ] && [ "${base_ver%%.*}" = "${head_ver%%.*}" ]; then
    sed 's/^/Removed: /' "$tmp/removed"
    echo "ERROR: functions or variables were removed since $tag; removals" \
         "wait for the next major version" >&2
    exit 1
fi
if [ $((status & 4)) -ne 0 ] || [ -s "$tmp/removed" ]; then
    what="an interface changed or went away"
    want="$((base_c + 1)):0:0"
elif [ -s "$tmp/added" ]; then
    what="functions or variables were added"
    want="$((base_c + 1)):0:$((base_a + 1))"
elif [ "$base_ver" != "$head_ver" ]; then
    what="the version moved to $head_ver with no ABI change"
    want="$base_c:$((base_r + 1)):$base_a"
else
    what="the ABI is unchanged"
    want="$base_c:$base_r:$base_a"
fi
cat "$tmp/abidiff.txt"
sed 's/^/Added: /' "$tmp/added"
sed 's/^/Removed: /' "$tmp/removed"
if [ "$lt" != "$want" ]; then
    IFS=: read -r want_c want_r want_a <<<"$want"
    echo "ERROR: $what since $tag ($base_c:$base_r:$base_a), but" \
         "-version-info is $lt. Set -version-info $want in Makefile.am, and" \
         "$(cmake_values "$want_c" "$want_r" "$want_a") in CMakeLists.txt." >&2
    exit 1
fi
echo "ABI check OK against $tag ($base_c:$base_r:$base_a -> $lt)"
