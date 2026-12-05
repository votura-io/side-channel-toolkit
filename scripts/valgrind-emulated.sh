#!/usr/bin/env bash
# Runs the Valgrind self-test (`scripts/ctgrind-selftest.sh`) for another architecture on a
# Debian x86-64 host, as root in a throwaway container: the Valgrind and C library packages of that
# architecture are unpacked into a directory of their own, and Valgrind's tool runs under QEMU's
# user mode. Without hardware of that architecture this is the next best check that Memcheck
# honors the client requests there.
#
#     scripts/valgrind-emulated.sh DEBIAN_ARCH RUST_TARGET [DEBIAN_SUITE]
#     scripts/valgrind-emulated.sh ppc64el powerpc64le-unknown-linux-gnu
#     scripts/valgrind-emulated.sh riscv64 riscv64gc-unknown-linux-gnu unstable
#     scripts/valgrind-emulated.sh armhf thumbv7neon-unknown-linux-gnueabihf
#
# Valgrind supports RISC-V 64 since 3.25, so riscv64 takes Valgrind from Debian unstable. It needs
# the packages qemu-user and the GNU cross compiler of the architecture.

set -u
debarch="${1:?usage: $0 DEBIAN_ARCH RUST_TARGET [DEBIAN_SUITE]}"
target="${2:?usage: $0 DEBIAN_ARCH RUST_TARGET [DEBIAN_SUITE]}"
suite="${3:-}"
case "$debarch" in
    ppc64el) qemu=qemu-ppc64le tool=memcheck-ppc64le-linux ;;
    s390x) qemu=qemu-s390x tool=memcheck-s390x-linux ;;
    riscv64) qemu=qemu-riscv64 tool=memcheck-riscv64-linux ;;
    armhf) qemu=qemu-arm tool=memcheck-arm-linux ;;
    *) echo "unknown architecture $debarch"; exit 2 ;;
esac

if [ -n "$suite" ]; then
    echo "deb http://deb.debian.org/debian $suite main" >/etc/apt/sources.list.d/$suite.list
    printf 'Package: *\nPin: release a=%s\nPin-Priority: 100\n' "$suite" >/etc/apt/preferences.d/$suite
fi
dpkg --add-architecture "$debarch"
apt-get update -qq || exit 2
root="/opt/valgrind-$debarch"
mkdir -p "$root/debs"
(
    cd "$root/debs" || exit 2
    apt-get download -qq "valgrind:$debarch${suite:+/$suite}" "libc6:$debarch" "libc6-dbg:$debarch" \
        "libgcc-s1:$debarch" || exit 2
    for deb in ./*.deb; do dpkg -x "$deb" "$root"; done
) || exit 2
# The packages place the libraries under /usr: the links that a merged /usr has elsewhere.
for dir in lib lib64; do [ -e "$root/$dir" ] || ln -s "usr/$dir" "$root/$dir"; done

wrap="$(mktemp -d)"
cat >"$wrap/valgrind" <<WRAP
#!/usr/bin/env bash
args=()
for a in "\$@"; do [[ \$a == --tool=* ]] || args+=("\$a"); done
VALGRIND_LIB=$root/usr/libexec/valgrind VALGRIND_LAUNCHER=$root/usr/bin/valgrind \\
    exec $qemu -L $root $root/usr/libexec/valgrind/$tool "\${args[@]}"
WRAP
chmod +x "$wrap/valgrind"
"$wrap/valgrind" --version

export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc
export CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_GNU_LINKER=powerpc64le-linux-gnu-gcc
export CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc
export CARGO_TARGET_THUMBV7NEON_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
cargo build --locked --release --target "$target" --features ctgrind,subtle,ctutils \
    --example ctgrind_selftest || exit 2
PATH="$wrap:$PATH" scripts/ctgrind-selftest.sh "target/$target/release/examples/ctgrind_selftest"
