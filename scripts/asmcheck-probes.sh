#!/usr/bin/env bash
# Builds the probes of embedded/probes into an object file for each target and runs ct-asmcheck
# on it: none of the probes (`p_`) may have a finding, and each leaky twin (`l_`) must have one.
# An object file is enough, since the probes call nothing but the helpers of the runtime (the
# products, divisions, fills and copies of compiler-builtins), which the checker knows by name. It
# needs only the Rust targets, no linker.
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
cargo build --quiet --locked --release --features asmcheck --bin ct-asmcheck || exit 2
status=0
for target in "${targets[@]}"; do
    dir="embedded/probes/target/obj-$target"
    rm -rf "$dir"
    # The names of the version-0 mangling, which Rust 1.85 does not use by default: the functions
    # that build a masking modulo q are read by name below.
    RUSTFLAGS="${RUSTFLAGS:-} -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$dir" \
        cargo rustc --quiet --release --target "$target" --lib \
        --manifest-path embedded/probes/Cargo.toml -- --emit obj || { status=1; continue; }
    object="$(find "$dir/$target/release" -name 'side_channel_toolkit_probes*.o' | head -1)"
    # On 32-bit Arm the functions that build a masking modulo q stay out of line: read them
    # themselves, as the users in embedded/probes instantiate them.
    extra=()
    case "$target" in
    thumb* | arm*)
        extra=(--clean "<side_channel_toolkit::mask::modular::Modular<"
            --clean "<side_channel_toolkit::mask::Boolean<u16, 2>>::to_modular")
        ;;
    esac
    if output="$(target/release/ct-asmcheck "$object" --clean p_ --leaky l_ ${extra[@]+"${extra[@]}"})"; then
        echo "ok: $target: $(printf '%s\n' "$output" | tail -1)"
    else
        echo "FAIL: $target"
        printf '%s\n' "$output" | grep -v '^ok '
        status=1
    fi
done
exit "$status"
