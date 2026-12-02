#!/bin/bash
# Which linkers and tools accept compressed debug sections and CREL in relocatable inputs.
R=~/tlcorpus/build-release/bin
HERE=$(cd "$(dirname "$0")" && pwd)
HX=~/tl-unix-study-target/release/hexcavator
W=/tmp/tlsupport; rm -rf $W; mkdir -p $W; cd $W
cat > a.cpp <<'X'
#include <cstdio>
#include <string>
template <class T> struct Box { T v; T get() const { return v; } };
inline int twice(int x) { return 2 * x; }
int fa(int x) { Box<int> b{x}; return twice(b.get()); }
X
cat > m.cpp <<'X'
#include <cstdio>
template <class T> struct Box { T v; T get() const { return v; } };
inline int twice(int x) { return 2 * x; }
int fa(int x);
int main() { Box<int> b{20}; std::printf("%d %d\n", fa(1), twice(b.get())); return 0; }
X
for cc in gcc clang; do
  cxx=$([ $cc = gcc ] && echo g++ || echo clang++)
  for f in a m; do $cxx -g -O0 -ffunction-sections -fdata-sections -c $f.cpp -o $cc-$f.o; done
  for v in zstd zlib; do
    # zcomp.py compresses archives: one member in, one out. (GNU objcopy
    # 2.46's --compress-debug-sections=zstd writes zlib: ch_type 1.)
    lv=$([ $v = zstd ] && echo 3 || echo 6)
    for f in a m; do
      rm -rf z1 && mkdir z1 && cp $cc-$f.o z1/ && $R/llvm-ar qc z1/in.a z1/$cc-$f.o
      python3 "$HERE/zcomp.py" $v $lv "$W/z1/out" z1/in.a > /dev/null
      (cd z1 && rm $cc-$f.o && $R/llvm-ar x out/in.a) && mv z1/$cc-$f.o $cc-$f-$v.o
    done
  done
done
for f in a m; do clang++ -g -O0 -ffunction-sections -fdata-sections -Wa,--crel,--allow-experimental-crel -c $f.cpp -o clang-$f-crel.o; done
readelf -SW gcc-a-zstd.o | grep -E 'debug_(info|str) ' | head -3
echo "== links (program output; debug sections identical to the uncompressed link?)"
for cc in gcc clang; do for v in plain zstd zlib crel; do
  [ $v = crel ] && [ $cc = gcc ] && continue
  sfx=$([ $v = plain ] && echo "" || echo "-$v")
  rm -f lib$v.a; $R/llvm-ar qc lib$cc$v.a $cc-a$sfx.o 2>/dev/null
  for ld in bfd gold lld mold; do
    out=$cc-$v-$ld
    if g++ -fuse-ld=$ld $cc-m$sfx.o lib$cc$v.a -o $out 2> $out.err; then
      res=$(./$out 2>&1 | tr '\n' ' ')
      if [ $v = plain ]; then st=ref; else
        cmp -s <($R/llvm-dwarfdump --debug-info --debug-line $cc-plain-$ld 2>&1 | sed 1d) <($R/llvm-dwarfdump --debug-info --debug-line $out 2>&1 | sed 1d) && st="dwarf same" || st="DWARF DIFFERS"
        cmp -s $cc-plain-$ld $out && st="$st, image identical" || st="$st, image differs"
      fi
      g=$(gdb -batch -nx -ex 'break fa' -ex run -ex bt -ex 'info locals' ./$out 2>&1 | grep -E '^#0|^b = ' | head -2 | tr '\n' ' ')
      echo "$cc $v $ld: ok, runs: $res; $st; gdb: $g"
    else echo "$cc $v $ld: LINK FAILED: $(head -c 300 $out.err | tr '\n' ' ')"; fi
  done
done; done
echo "== tools on the relocatable objects (variant / plain)"
t() { local name=$1; shift; local a b; a=$("$@" VAR 2>&1); b=$("$@" PLAIN 2>&1); echo "$name: $a / $b"; }
for o in gcc-a-zstd gcc-a-zlib clang-a-zstd clang-a-crel; do
  p=${o%-*}.o; o=$o.o
  echo "-- $o"
  echo "readelf --debug-dump=info subprograms: $(readelf --debug-dump=info $o 2>&1 | grep -c DW_TAG_subprogram) / $(readelf --debug-dump=info $p 2>&1 | grep -c DW_TAG_subprogram)"
  echo "readelf -r relocations: $(readelf -rW $o 2>&1 | grep -c R_X86_64) / $(readelf -rW $p 2>&1 | grep -c R_X86_64)"
  echo "objdump --dwarf=info subprograms: $(objdump --dwarf=info $o 2>&1 | grep -c DW_TAG_subprogram) / $(objdump --dwarf=info $p 2>&1 | grep -c DW_TAG_subprogram)"
  echo "objdump --dwarf=decodedline rows: $(objdump --dwarf=decodedline $o 2>&1 | grep -c 'a.cpp ') / $(objdump --dwarf=decodedline $p 2>&1 | grep -c 'a.cpp ')"
  echo "objdump -dr relocations: $(objdump -dr $o 2>&1 | grep -c R_X86_64) / $(objdump -dr $p 2>&1 | grep -c R_X86_64)"
  echo "objdump -dl source lines: $(objdump -dl $o 2>&1 | grep -cE 'a.cpp:[0-9]+') / $(objdump -dl $p 2>&1 | grep -cE 'a.cpp:[0-9]+')"
  echo "addr2line -f 0 in .text._Z2fai: $(addr2line -e $o -j .text._Z2fai -f 0x4 2>&1 | tr '\n' ' ') / $(addr2line -e $p -j .text._Z2fai -f 0x4 2>&1 | tr '\n' ' ')"
  echo "nm -l with lines: $(nm -l $o 2>&1 | grep -c 'a.cpp:') / $(nm -l $p 2>&1 | grep -c 'a.cpp:')"
  echo "gdb (object) info line fa: $(gdb -batch -nx -ex 'info line fa' $o 2>&1 | tr '\n' ' ' | cut -c1-80) / $(gdb -batch -nx -ex 'info line fa' $p 2>&1 | tr '\n' ' ' | cut -c1-80)"
  echo "llvm-dwarfdump subprograms: $($R/llvm-dwarfdump --debug-info $o 2>&1 | grep -c DW_TAG_subprogram) / $($R/llvm-dwarfdump --debug-info $p 2>&1 | grep -c DW_TAG_subprogram)"
  echo "llvm-readobj -r: $($R/llvm-readobj -r $o 2>&1 | grep -c R_X86_64) / $($R/llvm-readobj -r $p 2>&1 | grep -c R_X86_64)"
  echo "llvm-symbolizer: $($R/../../build-gcc/bin/llvm-symbolizer --obj=$o 'CODE .text._Z2fai+4' 2>&1 | tr '\n' ' ') / $($R/../../build-gcc/bin/llvm-symbolizer --obj=$p 'CODE .text._Z2fai+4' 2>&1 | tr '\n' ' ')"
done
echo "== gold with CREL: what it did"
./clang-crel-gold; echo "exit $?"
objdump -d --no-show-raw-insn clang-crel-gold | grep -A6 '<main>:' | head -8
