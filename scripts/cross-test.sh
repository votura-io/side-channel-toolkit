#!/usr/bin/env bash
# Runs the tests for another architecture, natively on x86-64 for i686 and under QEMU's user mode
# for the others, with the GNU cross linkers of Debian or Ubuntu:
#
#     scripts/cross-test.sh i686-unknown-linux-gnu | riscv64gc-unknown-linux-gnu |
#         powerpc64le-unknown-linux-gnu | s390x-unknown-linux-gnu |
#         thumbv7neon-unknown-linux-gnueabihf | armv7-unknown-linux-gnueabihf
#
# On riscv64 it runs the tests on a CPU with Zkt and then the test of `zkt` on one without, each
# time telling the test which answer to expect.

set -u
target="${1:?usage: $0 TARGET}"
export CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER="${I686_LINKER:-i686-linux-gnu-gcc}"
export CARGO_TARGET_THUMBV7NEON_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
export CARGO_TARGET_THUMBV7NEON_UNKNOWN_LINUX_GNUEABIHF_RUNNER="qemu-arm -L /usr/arm-linux-gnueabihf"
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_RUNNER="qemu-arm -L /usr/arm-linux-gnueabihf"
export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc
export CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_GNU_LINKER=powerpc64le-linux-gnu-gcc
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc
export CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_GNU_RUNNER="qemu-ppc64le -L /usr/powerpc64le-linux-gnu"
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER="qemu-s390x -L /usr/s390x-linux-gnu"
riscv="qemu-riscv64 -L /usr/riscv64-linux-gnu -cpu rv64"

case "$target" in
    riscv64gc-unknown-linux-gnu)
        CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER="$riscv,zkt=true" \
            SIDE_CHANNEL_TOOLKIT_EXPECT_ZKT=1 \
            cargo test --locked --target "$target" --all-features || exit 1
        CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_RUNNER="$riscv,zkt=false" \
            SIDE_CHANNEL_TOOLKIT_EXPECT_ZKT=0 \
            cargo test --locked --target "$target" --all-features --test zkt || exit 1
        ;;
    thumbv7neon-unknown-linux-gnueabihf)
        # Thumb state: the interpreter of `leakage` is checked against the processor.
        RUSTFLAGS="${RUSTFLAGS:-} --cfg side_channel_toolkit_thumb" \
            cargo test --locked --target "$target" --all-features || exit 1
        ;;
    *)
        cargo test --locked --target "$target" --all-features || exit 1
        ;;
esac
