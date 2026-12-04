#!/bin/sh
# Builds the size guard's ELF fixtures into testdata/elf/guard, from the
# sources here, for turbonop-lib's tests of the size guard in the ar
# personality (apps/turbonop-lib/src/unix/run/tests.rs):
#
#   small-{a,b}.o  g++ -O0: each defines a() or b() and holds a copy of
#                  small_one(), a few bytes in a COMDAT group, which a
#                  synthesized member costs more than it saves
#   large-{a,b}.o  the same with -DLARGE: large_one(), over 2 KB of code,
#                  which folding saves
#
# Run on Linux (WSL here: Ubuntu 26.04's g++), from anywhere.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
out="$src/../../../testdata/elf/guard"
mkdir -p "$out"
cd "$src"
for f in a b; do
    g++ -O0 -g0 -fno-asynchronous-unwind-tables -fno-ident -c "$f.cpp" -o "$out/small-$f.o"
    g++ -O0 -g0 -fno-asynchronous-unwind-tables -fno-ident -DLARGE -c "$f.cpp" -o "$out/large-$f.o"
done
ls -l "$out"
