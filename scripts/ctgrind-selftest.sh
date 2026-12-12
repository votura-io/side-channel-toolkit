#!/usr/bin/env bash
# Runs the self-test of the ctgrind hooks and of the primitives of ct under Valgrind's Memcheck.
# The cases clean and declassify must run without a report, the cases branch and register must be
# reported as a conditional jump and the case address as an undefined address. In ct-clean, every
# primitive of ct runs on secrets and Memcheck must report nothing. In ct-leaky, a leaky twin of
# each primitive runs, and each must be reported, which the self-test checks itself by counting
# Memcheck's errors around each case. In mask-clean every masking gadget runs on secret shares and
# Memcheck must report nothing, and in mask-leaky three twins, a branch on a Boolean share and a
# branch and a load at an address made from a share modulo q, must each be reported, counted as in
# ct-leaky. Outside Valgrind the self-test must refuse to run, so that a build without the client
# requests cannot pass.
#
# Usage: scripts/ctgrind-selftest.sh target/release/examples/ctgrind_selftest

set -u

bin="${1:?usage: $0 path/to/ctgrind_selftest}"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
vg=(valgrind --tool=memcheck --error-exitcode=99 --leak-check=no)
status=0

for case in clean declassify; do
    if "${vg[@]}" "$bin" "$case" >"$log" 2>&1; then
        echo "ok: $case runs without a report"
    else
        echo "FAIL: $case was reported"
        cat "$log"
        status=1
    fi
done

expect() {
    local case="$1" pattern="$2"
    "${vg[@]}" "$bin" "$case" >"$log" 2>&1
    local rc=$?
    if [ "$rc" -eq 99 ] && grep -q "$pattern" "$log"; then
        echo "ok: $case is reported ($pattern)"
    else
        echo "FAIL: $case is not reported as expected (exit status $rc)"
        cat "$log"
        status=1
    fi
}
expect branch "Conditional jump or move depends on uninitialised value"
expect address "Use of uninitialised value of size"
expect register "Conditional jump or move depends on uninitialised value"

for case in ct-clean mask-clean; do
    if "${vg[@]}" "$bin" "$case" >"$log" 2>&1; then
        echo "ok: $case runs without a report: $(grep -E '^clean:' "$log")"
    else
        echo "FAIL: $case was reported"
        cat "$log"
        status=1
    fi
done
# Memcheck's exit status says nothing here, since every twin causes errors: the self-test's own
# status tells whether each one did.
for case in ct-leaky mask-leaky; do
    if valgrind --tool=memcheck --leak-check=no "$bin" "$case" >"$log" 2>&1; then
        echo "ok: $case reports every twin: $(grep -E '^leaky:' "$log")"
    else
        echo "FAIL: $case, a twin was not reported or the run failed"
        grep -E '^(FAIL|leaky:)' "$log"
        tail -n 20 "$log"
        status=1
    fi
done

if "$bin" clean >/dev/null 2>&1; then
    echo "FAIL: the self-test ran outside Valgrind"
    status=1
else
    echo "ok: the self-test refuses to run outside Valgrind"
fi

exit "$status"
