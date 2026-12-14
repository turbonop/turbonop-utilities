#!/bin/sh
# Builds the ELF object model's golden fixtures into testdata/elf/model
# (or $1): small objects of tools/elf/model's sources, for every machine
# the model reads and by both toolchains (GNU's layouts differ from
# LLVM's): run in WSL (Ubuntu 26.04) from a copy of the repository under
# ~/dev, with gcc and GNU as 2.46, Ubuntu's clang 21 (every target), and
# LLVM 24 ($LLVM24, ~/tlcorpus/build-clang/bin: x86 and AArch64 only).
# Then, on Windows, `cargo test -p turbonop-elf-object --test golden` with
# UPDATE_GOLDEN=1 writes each one's goldens beside it (the model's dump,
# .model.txt; laid out afresh, .relaid), which the test then checks.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../testdata/elf/model}
llvm24=${LLVM24:-$HOME/tlcorpus/build-clang/bin}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$out"
src=$here/model
# (Neither the build's directory nor the sources' is recorded.)
common="-O2 -fno-asynchronous-unwind-tables -fno-ident -ffile-prefix-map=$src=. -ffile-prefix-map=$out=."
# GNU: as GCC 15 and GNU as write it, RELA; with -fcommon, a debug section
# compressed (zlib), and GCC's LTO symbol table; C++'s groups; GNU as's own.
gcc $common -fcommon -c "$src/objects.c" -o gcc-x86_64.o
gcc $common -g1 -gz=zlib -fdebug-prefix-map=$out=. -c "$src/objects.c" -o gcc-x86_64-zdebug.o
# (GCC's LTO streams record the working directory: /, from there.)
(cd / && gcc $common -flto -c "$src/objects.c" -o "$out/gcc-x86_64-lto.o")
g++ $common -fno-exceptions -fno-rtti -c "$src/comdat.cpp" -o gcc-x86_64-comdat.o
as "$src/gas.s" -o gas-x86_64.o
# LLVM 24: x86-64 (sections per function and datum, and CREL), i386
# (REL), AArch64 in both byte orders, and C++'s groups.
"$llvm24/clang" --target=x86_64-linux-gnu $common -ffunction-sections -fdata-sections -c "$src/objects.c" -o clang-x86_64.o
"$llvm24/clang" --target=x86_64-linux-gnu $common -Wa,--allow-experimental-crel -Wa,--crel -c "$src/objects.c" -o clang-x86_64-crel.o
"$llvm24/clang" --target=i386-linux-gnu $common -c "$src/objects.c" -o clang-i386.o
"$llvm24/clang" --target=aarch64-linux-gnu $common -c "$src/objects.c" -o clang-aarch64.o
"$llvm24/clang" --target=aarch64_be-linux-gnu $common -c "$src/objects.c" -o clang-aarch64_be.o
"$llvm24/clang++" --target=x86_64-linux-gnu $common -fno-exceptions -fno-rtti -c "$src/comdat.cpp" -o clang-x86_64-comdat.o
# Clang 21, the other machines: 32-bit ARM (A32 and Thumb, mapping
# symbols), RISC-V (relaxation pairs), PowerPC (64-bit both byte orders,
# and 32-bit), MIPS (32-bit big-endian, and 64-bit little-endian's
# three types in one r_info), LoongArch, s390x, SPARC.
for t in armv7a-linux-gnueabihf:arm thumbv7a-linux-gnueabihf:thumb \
         riscv64-linux-gnu:riscv64 riscv32-linux-gnu:riscv32 \
         powerpc64le-linux-gnu:ppc64le powerpc64-linux-gnu:ppc64 powerpc-linux-gnu:ppc \
         mips-linux-gnu:mips mips64el-linux-gnuabi64:mips64el \
         loongarch64-linux-gnu:loongarch64 s390x-linux-gnu:s390x sparcv9-linux-gnu:sparcv9; do
  target=${t%%:*}
  name=${t##*:}
  clang-21 --target=$target $common -c "$src/objects.c" -o clang-$name.o
done
