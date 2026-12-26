#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Builds testdata/elf/pieces-gcc.so and testdata/elf/pieces-lines.so, on Linux
# (x86-64), with g++ and clang++, and GNU ld, which folds no functions. The
# first is described in full; the second, by Clang's line tables only, which
# have functions' names without their scopes and parameters. Neither has a
# file of the compiler's or the C library's in it.
#
#     sh tools/elf/pieces/build.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=$here/../../../testdata/elf
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cp "$here/pieces.cpp" "$work"
cd "$work"
build() {
    name=$1
    shift
    flags="-O2 -std=c++17 -fpic -fvisibility=hidden -ffunction-sections"
    flags="$flags -ffile-prefix-map=$work=/build"
    "$@" $flags -c pieces.cpp -o pieces.o
    "$@" $flags -DOTHER -c pieces.cpp -o other.o
    ld -shared --gc-sections --eh-frame-hdr -o "$out/$name" pieces.o other.o
}
build pieces-gcc.so g++ -g
build pieces-lines.so clang++ -gline-tables-only
