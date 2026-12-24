#!/bin/bash
# Builds two rv32i images, blood and c. build.mjs makes the broken ones by patching out the overdraft branch.
# Blood 0.0.22 has no riscv32 target. Its wasm32 LLVM IR is retargeted with clang's rv32i backend.
set -euo pipefail
cd "$(dirname "$0")"; ROOT=$PWD
export PATH="$HOME/.blood/bin:$PATH" BLOOD_CC=/usr/bin/clang-20
CC="clang-20 --target=riscv32-unknown-none-elf -march=rv32i -mabi=ilp32 -mno-relax -Oz -ffreestanding -fno-builtin -ffunction-sections -fdata-sections"
mkdir -p out
$CC -c crt0.S -o out/crt0.o
$CC -c rt.c -o out/rt.o
$CC -c blood-rt.c -o out/blood-rt.o
link() {
  ld.lld-20 -m elf32lriscv --gc-sections -T link.ld out/crt0.o "$1" out/rt.o out/blood-rt.o -o "$2.elf"
  llvm-objcopy-20 -O binary "$2.elf" "$2.bin"
  # Fail if anything outside RV32I slipped in.
  if llvm-objdump-20 -d --mattr=+m,+a,+c "$2.elf" | grep -E '\s(mul|mulh|mulhu|div|divu|rem|remu|lr\.w|sc\.w|c\.[a-z]+)\s'; then echo "non-rv32i op in $2"; exit 1; fi
  wc -c "$2.bin"
}
$CC -c c/ledger.c -o out/c.o; link out/c.o out/c
for v in blood; do
  guard='amt > s[3]'
  rm -rf out/$v; mkdir -p out/$v
  echo 'Package { name: "ledger", ffi: Ffi { symbols: ["step"] } }' > out/$v/package.blood
  sed "s/@GUARD@/$guard/" blood/ledger.blood.in > out/$v/ledger.blood
  # `--emit ir` only takes a main(), so capture the IR Blood hands to clang for its wasm32 cdylib build.
  mkdir -p out/$v/ir out/$v/home
  (cd out/$v && blood check && HOME="$PWD/home" BLOOD_CC="$ROOT/cc-capture.sh" BLOOD_IR_DIR="$PWD/ir" blood build . --target wasm32-unknown-unknown --emit cdylib -o ledger.wasm)
  ll=$(grep -l '^define ccc i32 @step(' out/$v/ir/*.ll)
  sed -E 's/^target datalayout.*//; s/^target triple.*/target triple = "riscv32-unknown-none-elf"/; s/"target-(cpu|features)"="[^"]*"//g; s/"wasm-[a-z-]+"="[^"]*"//g; s/ thread_local / /; s/call ptr @llvm.threadlocal.address.p0\(ptr (@[A-Za-z0-9_]+)\)/getelementptr i8, ptr \1, i32 0/' "$ll" > out/$v/rv.ll
  $CC -Wno-override-module -c out/$v/rv.ll -o out/$v.o
  link out/$v.o out/$v
done
