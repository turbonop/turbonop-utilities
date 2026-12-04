#!/bin/sh
# Builds the ELF objects of turbonop-lib's defaults test into
# testdata/turbonop-lib/defaults/elf, from the sources here, and then the
# archives archives.txt lists that GNU ar and ranlib make (archives.py
# make --tools gnu). In Linux, with g++, clang++, and binutils; run before
# build.cmd, whose llvm-ar archives are of these objects.
#
#   elf/gcc-{a,b,c}.o     g++ -O1 -g, x86-64
#   elf/clang-{a,b,c}.o   clang++ -O1 -g, aarch64
#
# The objects are compiled in a temporary directory, its path mapped to
# `.` (-ffile-prefix-map), so they name no one's directories.
#
#   sh tools/turbonop-lib/defaults/build.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../../../testdata/turbonop-lib/defaults/elf"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
cp "$here"/*.cpp "$here"/shared.h "$work"
cd "$work"
for s in a b c; do
  ${GXX:-g++} -std=c++17 -O1 -g -ffile-prefix-map="$work"=. -c "$s.cpp" -o "gcc-$s.o"
  ${CLANGXX:-clang++} --target=aarch64-linux-gnu -std=c++17 -O1 -g \
    -ffile-prefix-map="$work"=. -c "$s.cpp" -o "clang-$s.o"
done
cp gcc-?.o clang-?.o "$out"
cd "$here"
python3 "$here/archives.py" make --tools gnu
