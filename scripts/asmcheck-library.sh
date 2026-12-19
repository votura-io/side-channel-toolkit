#!/usr/bin/env bash
# Builds the probes of examples/asmcheck_probes.rs into a shared library for TARGET, linked by the
# GNU cross linker of Debian or Ubuntu, and runs ct-asmcheck on it with both back ends: no probe
# (`ct_probe_`) may have a finding, and each leaky twin (`ct_leaky_`) must have one. A library
# shows what an object file of embedded/probes does not (scripts/asmcheck-probes.sh): the code of
# the standard library that the probes call, and the calls of the C library through the procedure
# linkage table.
#
#     scripts/asmcheck-library.sh TARGET
#
# TARGET is armv7-unknown-linux-gnueabihf, thumbv7neon-unknown-linux-gnueabihf or
# riscv64gc-unknown-linux-gnu, the targets of the cross job whose code the checker reads. For other
# targets it checks nothing. On 32-bit Arm the shuffles of 128 elements need more states than the
# default (--states 16384), about 30 s and 200 MB each.

set -u
cd "$(dirname "$0")/.." || exit 2
target="${1:?usage: $0 TARGET}"
args=()
case "$target" in
    armv7-unknown-linux-gnueabihf | thumbv7neon-unknown-linux-gnueabihf)
        export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
        export CARGO_TARGET_THUMBV7NEON_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
        args=(--states 16384)
        ;;
    riscv64gc-unknown-linux-gnu)
        export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc
        ;;
    *)
        echo "asmcheck-library.sh: the checker reads no code of $target"
        exit 0
        ;;
esac
# The checker runs on the host, and RUSTFLAGS is for the probes of TARGET.
env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
    cargo build --quiet --locked --release --features asmcheck --bin ct-asmcheck || exit 2
built="${CARGO_TARGET_DIR:-target}"
status=0
for backend in asm portable; do
    flags="${RUSTFLAGS:-}"
    [ "$backend" = portable ] && flags="$flags --cfg side_channel_toolkit_portable"
    RUSTFLAGS="$flags" cargo build --quiet --locked --release --target "$target" \
        --example asmcheck_probes || { status=1; continue; }
    library="$built/$target/release/examples/libasmcheck_probes.so"
    if output="$("$built/release/ct-asmcheck" "$library" --clean ct_probe_ --leaky ct_leaky_ \
        ${args[@]+"${args[@]}"})"; then
        echo "ok: $target, $backend: $(printf '%s\n' "$output" | tail -1)"
    else
        echo "FAIL: $target, $backend"
        printf '%s\n' "$output" | grep -v '^ok '
        status=1
    fi
done
exit "$status"
