#!/usr/bin/env bash
# The RV32 interpreter of `leakage` against QEMU: builds embedded/rv32-isa for RV32 with every
# extension that the interpreter knows, runs it under qemu-system-riscv32 with the same extensions,
# where it prints every round of every case into a log, and runs tests/leakage_qemu.rs, which runs
# the same program in the interpreter and compares. It needs qemu-system-riscv32 and the Rust
# target riscv32imac-unknown-none-elf.
#
#     scripts/leakage-qemu.sh
#
# The Hazard3 processor of the RP2350 brings Zba, Zbb, Zbs, Zbkb, Zcb and Zcmp, which rustc
# enables through the processor without a warning about Zcmp, and the other extensions come as
# target features. Zcmp takes the encodings of Zcd, so QEMU runs without D. QEMU writes what the
# program prints through semihosting to its standard error.

set -eu
cd "$(dirname "$0")/.."
root=$PWD
target=riscv32imac-unknown-none-elf
dir=${CARGO_TARGET_DIR:-$root/embedded/rv32-isa/target}
(
    cd embedded/rv32-isa
    RUSTFLAGS="-C link-arg=-T$root/embedded/boards/riscv-virt.ld -C link-arg=--no-gc-sections \
-C target-cpu=rp2350-hazard3 -C target-feature=+zbc,+zbkc,+zbkx,+zicond" \
        CARGO_TARGET_DIR="$dir" cargo build --locked --release --target "$target"
)
elf=$dir/$target/release/rv32-isa
log=$dir/rv32-isa-qemu.log
cpu=rv32,zba=true,zbb=true,zbc=true,zbs=true,zbkb=true,zbkc=true,zbkx=true,zicond=true
cpu=$cpu,zcb=true,zcmp=true,d=false
timeout 120 qemu-system-riscv32 -M virt -bios none -cpu "$cpu" -nographic -monitor none \
    -serial none -semihosting-config enable=on,target=native -kernel "$elf" > "$log" 2>&1
echo "QEMU: $(grep -c '^case ' "$log") cases in $log"
SIDE_CHANNEL_TOOLKIT_RV32_ISA=$elf SIDE_CHANNEL_TOOLKIT_RV32_ISA_LOG=$log \
    cargo test --locked --release --features leakage --test leakage_qemu -- --ignored --nocapture
