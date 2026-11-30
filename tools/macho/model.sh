#!/bin/sh
# Builds the Mach-O object model's golden fixtures into testdata/macho/model
# (or $1): objects of crates/formats/macho-object/corpus's sources for every
# CPU the model reads (x86-64 and ARM64; arm64_32; i386 and ARMv7, whose
# scattered relocations come in pairs), C and C++ (compact unwind,
# __eh_frame, LSDAs), with debug information once (__DWARF's local
# relocations), and its assembly (data in code, optimization hints). Run in
# WSL (Ubuntu 26.04) from a copy of the repository under ~/dev, with
# Ubuntu's clang 21 ($CLANG): no SDK is needed. Then, on Windows,
# `cargo test -p turbonop-macho-object --test golden` with UPDATE_GOLDEN=1
# writes each one's goldens beside it (the model's dump, .model.txt; laid
# out afresh, .relaid), which the test then checks.
set -e
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../../crates/formats/macho-object/corpus" && pwd)
out=${1:-$here/../../testdata/macho/model}
cc=${CLANG:-clang-21}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$out"
# (Neither the build's directory nor the sources' is recorded.)
common="-fno-ident -ffile-prefix-map=$src=. -ffile-prefix-map=$out=."
for t in x86_64-apple-macos13:x86_64 arm64-apple-macos13:arm64 arm64_32-apple-watchos5:arm64_32 \
         i386-apple-macos10.13:i386 armv7-apple-ios9:armv7; do
  target=${t%%:*}
  name=${t##*:}
  "$cc" --target=$target $common -O2 -fcommon -c "$src/tricky.c" -o c-$name.o
  "$cc" --target=$target $common -O0 -c "$src/cut.c" -o cut-$name.o
done
for t in x86_64-apple-macos13:x86_64 arm64-apple-macos13:arm64; do
  target=${t%%:*}
  name=${t##*:}
  "$cc" --target=$target $common -O2 -c "$src/tricky.cpp" -o cpp-$name.o
done
"$cc" --target=arm64-apple-macos13 $common -O1 -g -c "$src/tricky.c" -o c-g-arm64.o
"$cc" --target=x86_64-apple-macos13 -c "$src/x86_64.s" -o asm-x86_64.o
"$cc" --target=arm64-apple-macos13 -c "$src/arm64.s" -o asm-arm64.o
