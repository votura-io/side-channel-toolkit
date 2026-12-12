#!/usr/bin/env bash
# Builds the self-test of `ctgrind` for MemorySanitizer on a nightly compiler and checks that it
# reports what it must: nothing in the cases `clean`, `declassify`, `ct-clean` and `mask-clean`,
# every case of `branch`, `address`, `register`, `ct-leaky` and `mask-leaky`, and the case `teeth`,
# a window that expects a report around clean code, must end the program.
#
#     scripts/msan-selftest.sh [TARGET]    # x86_64-unknown-linux-gnu by default
#
# It needs `rustup toolchain install nightly --component rust-src`.

set -u
target="${1:-x86_64-unknown-linux-gnu}"
export RUSTFLAGS="-Zsanitizer=memory -Zsanitizer-recover=memory \
-Cllvm-args=-msan-eager-checks=0 -Cllvm-args=-msan-check-access-address=1 \
--cfg side_channel_toolkit_msan"
# On AArch64, -Zbuild-std instruments the helpers of compiler_builtins that atomic operations call,
# and MemorySanitizer's runtime calls one of them before its shadow memory exists, so every program
# crashes in __msan_init (rust-lang/rust#166163). With libgcc linked in whole, the program runs on
# libgcc's helpers, which are not instrumented. That matters only for a secret that passes through
# an atomic operation, and none in the self-test does.
case "$target" in
aarch64-*)
    libgcc="$(cc -print-libgcc-file-name)" || exit 2
    RUSTFLAGS="$RUSTFLAGS -Clink-arg=-Wl,--whole-archive -Clink-arg=$libgcc \
-Clink-arg=-Wl,--no-whole-archive"
    ;;
esac
cargo +nightly build -Zbuild-std --target "$target" --release --features subtle,ctutils \
    --example ctgrind_selftest || exit 2
bin="target/$target/release/examples/ctgrind_selftest"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
status=0

# A report ends the program in these.
for case in clean declassify ct-clean mask-clean; do
    if MSAN_OPTIONS=halt_on_error=1 "$bin" "$case" >"$log" 2>&1; then
        echo "ok: $case runs without a report $(grep -E '^clean:' "$log")"
    else
        echo "FAIL: $case was reported"
        cat "$log"
        status=1
    fi
done

# Every case here runs in a window that expects a report, and a report outside a window makes
# the exit status nonzero.
for case in branch address register ct-leaky mask-leaky; do
    if MSAN_OPTIONS=halt_on_error=0 "$bin" "$case" >"$log" 2>&1; then
        echo "ok: $case is reported $(grep -E '^leaky:' "$log")"
    else
        echo "FAIL: $case is not reported as expected"
        cat "$log"
        status=1
    fi
done

if MSAN_OPTIONS=halt_on_error=0 "$bin" teeth >"$log" 2>&1; then
    echo "FAIL: a window around clean code passed"
    cat "$log"
    status=1
elif grep -q "Expected use of uninitialized value not found" "$log"; then
    echo "ok: a window around clean code ends the program"
else
    echo "FAIL: teeth ended for another reason"
    cat "$log"
    status=1
fi
exit "$status"
