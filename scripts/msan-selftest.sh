#!/usr/bin/env bash
# Builds the self-test of `ctgrind` for MemorySanitizer on a nightly compiler and checks that it
# reports what it must: nothing in the cases `clean`, `declassify` and `ct-clean`, every case of
# `branch`, `address`, `register` and `ct-leaky`, and the case `teeth`, a window that expects a
# report around clean code, must end the program.
#
#     scripts/msan-selftest.sh [TARGET]    # x86_64-unknown-linux-gnu by default
#
# It needs `rustup toolchain install nightly --component rust-src`.

set -u
target="${1:-x86_64-unknown-linux-gnu}"
export RUSTFLAGS="-Zsanitizer=memory -Zsanitizer-recover=memory \
-Cllvm-args=-msan-eager-checks=0 -Cllvm-args=-msan-check-access-address=1 \
--cfg side_channel_toolkit_msan"
cargo +nightly build -Zbuild-std --target "$target" --release --features subtle,ctutils \
    --example ctgrind_selftest || exit 2
bin="target/$target/release/examples/ctgrind_selftest"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
status=0

# MemorySanitizer keeps its shadow of memory at fixed addresses, and a kernel that spreads where it
# loads a program wider than that layout allows can make the program crash before it starts. If a
# first run is killed by a signal, the runs below turn that randomization off for the program
# alone (setarch -R), and this prints what it found.
run=()
MSAN_OPTIONS=halt_on_error=1 "$bin" clean >"$log" 2>&1
first=$?
if [ "$first" -gt 128 ]; then
    echo "a first run was killed by signal $((first - 128)): $(uname -m), kernel $(uname -r)," \
        "page size $(getconf PAGESIZE), vm.mmap_rnd_bits" \
        "$(cat /proc/sys/vm/mmap_rnd_bits 2>/dev/null || echo unknown)"
    cat "$log"
    if command -v setarch >/dev/null; then
        run=(setarch "$(uname -m)" -R)
        MSAN_OPTIONS=halt_on_error=1:verbosity=1 "${run[@]}" "$bin" clean >"$log" 2>&1
        echo "without the randomization it ended with status $?:"
        cat "$log"
    fi
fi

# A report ends the program in these.
for case in clean declassify ct-clean mask-clean; do
    if MSAN_OPTIONS=halt_on_error=1 ${run[@]+"${run[@]}"} "$bin" "$case" >"$log" 2>&1; then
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
    if MSAN_OPTIONS=halt_on_error=0 ${run[@]+"${run[@]}"} "$bin" "$case" >"$log" 2>&1; then
        echo "ok: $case is reported $(grep -E '^leaky:' "$log")"
    else
        echo "FAIL: $case is not reported as expected"
        cat "$log"
        status=1
    fi
done

if MSAN_OPTIONS=halt_on_error=0 ${run[@]+"${run[@]}"} "$bin" teeth >"$log" 2>&1; then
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
