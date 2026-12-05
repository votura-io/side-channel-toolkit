#!/usr/bin/env bash
# Builds the bare-metal test in embedded/ for each board and runs it under qemu-system with
# semihosting: every primitive of `ct`, and `spec::index`, against plain Rust, on Cortex-M0 (BBC
# micro:bit), Cortex-M3 (LM3S6965), Cortex-M4 (MPS2 AN386), Cortex-M33 (MPS2 AN505) and RV32
# (QEMU's virt machine), and on RV32 the instructions that each primitive retires. It needs
# qemu-system-arm and qemu-system-riscv32, and the Rust targets
# thumbv6m-none-eabi, thumbv7m-none-eabi, thumbv7em-none-eabihf, thumbv8m.main-none-eabihf and
# riscv32imc-unknown-none-elf.
#
#     scripts/qemu-system-test.sh [BOARD...]
#     RUSTFLAGS='--cfg side_channel_toolkit_portable' scripts/qemu-system-test.sh

set -u
cd "$(dirname "$0")/../embedded" || exit 2
boards=("$@")
[ ${#boards[@]} -gt 0 ] || boards=(microbit lm3s6965evb mps2-an386 mps2-an505 riscv-virt)
status=0
for board in "${boards[@]}"; do
    case "$board" in
        microbit) target=thumbv6m-none-eabi qemu=(qemu-system-arm -M microbit) ;;
        lm3s6965evb) target=thumbv7m-none-eabi qemu=(qemu-system-arm -M lm3s6965evb) ;;
        mps2-an386) target=thumbv7em-none-eabihf qemu=(qemu-system-arm -M mps2-an386) ;;
        mps2-an505) target=thumbv8m.main-none-eabihf qemu=(qemu-system-arm -M mps2-an505) ;;
        riscv-virt)
            target=riscv32imc-unknown-none-elf
            # -icount makes minstret count instructions, for the test's instruction counts
            qemu=(qemu-system-riscv32 -M virt -bios none -icount shift=0)
            ;;
        *) echo "unknown board $board"; exit 2 ;;
    esac
    RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-T$PWD/boards/$board.ld -C link-arg=-L$PWD/boards" \
        CARGO_TARGET_DIR="target/$board" \
        cargo build --release --target "$target" || { echo "FAIL: $board does not build"; status=1; continue; }
    elf="target/$board/$target/release/side-channel-toolkit-embedded-test"
    if timeout 600 "${qemu[@]}" -nographic -monitor none -serial none \
        -semihosting-config enable=on,target=native -kernel "$elf"; then
        echo "ok: $board ($target)"
    else
        echo "FAIL: $board ($target)"
        status=1
    fi
done
exit "$status"
