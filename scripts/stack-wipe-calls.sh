#!/usr/bin/env bash
# Checks that `wipe::wipe_stack` makes no call while it writes the stack, so that no frame of its
# own stays below the bytes it overwrote (docs/testing.md, "Wiping"). For each target, a crate of
# its own calls `wipe_stack::<24576>()` and `wipe_stack::<100>()`, as a dependent does, and the
# assembly of the two functions that write the area must hold no call. Windows calls `__chkstk`, its
# probe of the stack, before the frame exists, and that call is allowed. It needs only the Rust
# targets, no linker.
#
#     scripts/stack-wipe-calls.sh [TARGET...]

set -u
root=$(cd "$(dirname "$0")/.." && pwd)
targets=("$@")
[ ${#targets[@]} -gt 0 ] || targets=(
    x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu i686-unknown-linux-gnu
    armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu s390x-unknown-linux-gnu
    powerpc64le-unknown-linux-gnu thumbv6m-none-eabi thumbv7em-none-eabihf
    riscv32imc-unknown-none-elf aarch64-apple-darwin x86_64-apple-darwin x86_64-pc-windows-msvc
)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/probe"
cat > "$work/probe/Cargo.toml" <<EOF
[package]
name = "probe"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
path = "lib.rs"

[dependencies]
side-channel-toolkit = { path = "$root", default-features = false }

[workspace]
EOF
# The toolkit's lockfile, so that its dependencies are the versions that its other checks build.
cp "$root/Cargo.lock" "$work/probe/Cargo.lock"
cat > "$work/probe/lib.rs" <<'EOF'
#![no_std]
#[inline(never)]
pub fn large() {
    side_channel_toolkit::wipe::wipe_stack::<24576>();
}
#[inline(never)]
pub fn small() {
    side_channel_toolkit::wipe::wipe_stack::<100>();
}
EOF
status=0
for target in "${targets[@]}"; do
    (cd "$work/probe" && CARGO_TARGET_DIR="$work/target" cargo rustc --quiet --release \
        --target "$target" --lib -- --emit asm) </dev/null || { status=1; continue; }
    asm=$(find "$work/target/$target" -name 'probe-*.s' | head -n 1)
    [ -n "$asm" ] || { echo "$target: no assembly"; status=1; continue; }
    # The bodies of the functions that write the area, from their labels to their ends.
    bodies=$(awk '/stack_area[^ ]*:$/ {on = 1}
        on {print}
        on && /\.cfi_endproc|\.seh_endproc|\.Lfunc_end/ {on = 0}' "$asm")
    count=$(grep -c 'stack_area[^ ]*:$' "$asm")
    calls=$(printf '%s\n' "$bodies" |
        grep -E '^[[:space:]]+(call[lq]?|bl|blx|jal|jalr|brasl|basr|bctrl|tail)[[:space:]]' |
        grep -v '__chkstk' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+/ /g')
    if [ "$count" -ne 2 ]; then
        echo "$target: $count functions that write the area, expected 2"
        status=1
    elif [ -n "$calls" ]; then
        echo "$target: calls: $(printf '%s' "$calls" | tr '\n' ';')"
        status=1
    else
        echo "$target: no call"
    fi
done
exit $status
