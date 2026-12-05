#!/usr/bin/env bash
# Compiles the probes of embedded/probes for each target and checks their assembly
# (scripts/probe-branches.py): no conditional branch outside the loops over public lengths, and on
# RISC-V only instructions on Zkt's list. It needs only the Rust targets, no linker.
#
#     scripts/probe-branches.sh [TARGET...]

set -u
cd "$(dirname "$0")/.." || exit 2
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(
    thumbv6m-none-eabi thumbv7m-none-eabi thumbv7em-none-eabihf thumbv8m.main-none-eabihf
    riscv32imc-unknown-none-elf riscv64gc-unknown-linux-gnu
)
status=0
for target in "${targets[@]}"; do
    dir="embedded/probes/target/asm-$target"
    rm -rf "$dir"
    CARGO_TARGET_DIR="$dir" cargo rustc --quiet --release --target "$target" --lib \
        --manifest-path embedded/probes/Cargo.toml -- --emit asm || { status=1; continue; }
    asm="$(find "$dir/$target/release" -name 'side_channel_toolkit_probes*.s' | head -1)"
    python3 scripts/probe-branches.py "$target" "$asm" || status=1
done
exit "$status"
