#!/usr/bin/env bash
# Builds the probes of embedded/probes into an object file for each target and runs ct-asmcheck
# on it: none of the probes (`p_`) and of the probes of the checker itself (`c_`) may have a
# finding, and each leaky twin (`l_`) must have one.
# An object file is enough: the probes call the helpers of the runtime (the products, divisions,
# fills and copies of compiler-builtins), which the checker knows by name, and functions of the
# file, which it follows through the relocations of the calls. It needs only the Rust targets, no
# linker.
#
#     scripts/asmcheck-probes.sh [TARGET...]

set -u
cd "$(dirname "$0")/.." || exit 2
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(
    thumbv6m-none-eabi thumbv7m-none-eabi thumbv7em-none-eabihf thumbv8m.main-none-eabihf
    thumbv7neon-unknown-linux-gnueabihf armv7-unknown-linux-gnueabihf
    riscv32imc-unknown-none-elf riscv64gc-unknown-linux-gnu
)
# The checker runs on the host, and RUSTFLAGS is for the probes: `-C target-cpu=spacemit-x60` made
# rustc on x86-64 fail on the dependencies of the checker.
env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
    cargo build --quiet --locked --release --features asmcheck --bin ct-asmcheck || exit 2
checker="${CARGO_TARGET_DIR:-target}/release/ct-asmcheck"
status=0
for target in "${targets[@]}"; do
    dir="embedded/probes/target/obj-$target"
    rm -rf "$dir"
    RUSTFLAGS="${RUSTFLAGS:-}" CARGO_TARGET_DIR="$dir" \
        cargo rustc --quiet --release --target "$target" --lib \
        --manifest-path embedded/probes/Cargo.toml -- --emit obj || { status=1; continue; }
    object="$(find "$dir/$target/release" -name 'side_channel_toolkit_probes*.o' | head -1)"
    if output="$("$checker" "$object" --clean p_ --clean c_ --leaky l_)"; then
        echo "ok: $target: $(printf '%s\n' "$output" | tail -1)"
    else
        echo "FAIL: $target"
        printf '%s\n' "$output" | grep -v '^ok '
        status=1
    fi
done
exit "$status"
