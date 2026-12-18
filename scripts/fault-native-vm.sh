#!/bin/sh
# The native fault campaigns of tests/fault_native.rs on an architecture that QEMU emulates, in a
# virtual machine, since QEMU's user mode has no ptrace: builds the test statically for TARGET, puts
# it with busybox into an initramfs whose init runs it, boots Debian's kernel for the architecture
# under qemu-system, prints what the test prints and exits with its exit code.
#
#   scripts/fault-native-vm.sh TARGET [--portable] [TEST ...]
#
# TARGET is riscv64gc-unknown-linux-gnu, powerpc64le-unknown-linux-gnu, s390x-unknown-linux-gnu or
# aarch64-unknown-linux-gnu, which CI runs natively, for a machine of another architecture.
# --portable measures the compiled code (RUSTFLAGS="--cfg side_channel_toolkit_portable"), TEST
# names select tests as the test harness does. Runs as root on Debian trixie, with the cross C
# compiler of TARGET, qemu-system-misc (RISC-V and s390x), qemu-system-ppc or qemu-system-arm
# (AArch64), cpio and gzip: it adds the architecture to dpkg and downloads its kernel and
# busybox-static once, into WORK (target/fault-vm). The faults are shared out among SHARDS (1)
# shards, each every SHARDS-th fault (FAULT_NATIVE_SHARD), and this run boots SHARD_COUNT (all)
# virtual machines side by side for the shards from SHARD_FROM (0), so that several runs can share a
# campaign, each with CPUS processors (1) and MEMORY (2G): several small machines use the host
# better than one large one, whose processors QEMU makes wait for each other whenever the guest
# flushes the translations of all of them, at every fork and exit. Machines of two processors lost
# forked children to segmentation faults before they ran on s390x, and on RISC-V 64 and PowerPC 64
# lost workers of the test to SIGKILL or waited for ever in some shards, for causes not found:
# machines of one processor ran those shards through.
set -eu

target=$1
shift
rustflags="-C target-feature=+crt-static"
if [ "${1:-}" = --portable ]; then
    rustflags="$rustflags --cfg side_channel_toolkit_portable"
    shift
fi
work=${WORK:-target/fault-vm}
shards=${SHARDS:-1}
from=${SHARD_FROM:-0}
count=${SHARD_COUNT:-$shards}
cpus=${CPUS:-1}
memory=${MEMORY:-2G}

case $target in
aarch64-unknown-linux-gnu)
    arch=arm64 flavor=arm64 gcc=aarch64-linux-gnu-gcc console=ttyAMA0
    qemu="qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nic none"
    ;;
riscv64gc-unknown-linux-gnu)
    arch=riscv64 flavor=riscv64 gcc=riscv64-linux-gnu-gcc console=ttyS0
    qemu="qemu-system-riscv64 -machine virt -bios default"
    ;;
powerpc64le-unknown-linux-gnu)
    arch=ppc64el flavor=powerpc64le gcc=powerpc64le-linux-gnu-gcc console=hvc0
    qemu="qemu-system-ppc64 -machine pseries -cpu POWER9 -vga none"
    ;;
s390x-unknown-linux-gnu)
    arch=s390x flavor=s390x gcc=s390x-linux-gnu-gcc console=ttysclp0
    qemu="qemu-system-s390x -machine s390-ccw-virtio -cpu max"
    ;;
*)
    echo "fault-native-vm.sh: no virtual machine for $target" >&2
    exit 2
    ;;
esac
tests=${*:+ $*}

# The test, static, so that the initramfs needs no C library.
linker_var=CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER
binary=$(env "$linker_var=$gcc" RUSTFLAGS="$rustflags" cargo test --locked --release \
    --target "$target" --features asmcheck,lock --test fault_native --no-run \
    --message-format=json | sed -n 's/.*"executable":"\([^"]*\/fault_native-[^"]*\)".*/\1/p' |
    tail -n 1)
test -n "$binary"

# The kernel and busybox of the architecture, once.
mkdir -p "$work"
if [ ! -d "$work/$arch" ]; then
    dpkg --add-architecture "$arch"
    apt-get update -qq
    kernel=$(apt-cache depends "linux-image-$flavor:$arch" |
        awk '/Depends: linux-image-[0-9]/ { print $2; exit }')
    mkdir -p "$work/$arch.debs" "$work/$arch"
    (cd "$work/$arch.debs" && apt-get download -qq "$kernel" "busybox-static:$arch")
    for deb in "$work/$arch.debs"/*.deb; do
        dpkg-deb --fsys-tarfile "$deb" | tar -x -C "$work/$arch" ./boot ./usr/bin/busybox \
            2>/dev/null || true
    done
fi
kernel=$(ls "$work/$arch"/boot/vmlinu* | head -n 1)

# The initramfs: busybox, the test, and an init that runs it and powers off.
root="$work/$arch.root"
rm -rf "$root"
mkdir -p "$root/bin" "$root/proc" "$root/dev" "$root/sys" "$root/tmp"
cp "$work/$arch/usr/bin/busybox" "$root/bin/busybox"
cp "$binary" "$root/fault_native"
cat > "$root/init" <<EOF
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t devtmpfs dev /dev
echo 0 > /proc/sys/kernel/printk 2>/dev/null
echo "fault-native-vm: \$(uname -m), \$(nproc) processors"
export FAULT_NATIVE_ALARM=60
/fault_native --ignored --nocapture --test-threads=1$tests
echo "fault-native-vm: exit \$?"
poweroff -f
EOF
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc 2>/dev/null | gzip -1) > "$work/$arch.initrd"

# The runs. The test's exit code comes back through the console.
boot() {
    shard=""
    if [ "$shards" -gt 1 ]; then shard=" FAULT_NATIVE_SHARD=$1/$shards"; fi
    $qemu -smp "$cpus" -m "$memory" -accel tcg,thread=multi -nographic -no-reboot \
        -kernel "$kernel" -initrd "$work/$arch.initrd" \
        -append "console=$console rdinit=/init quiet loglevel=1$shard"
}
last=$((from + count))
if [ "$count" -eq 1 ]; then
    boot "$from" | tee "$work/$arch.$from.log"
else
    k=$from
    while [ "$k" -lt "$last" ]; do
        boot "$k" > "$work/$arch.$k.log" 2>&1 &
        k=$((k + 1))
    done
    wait
fi
status=0
k=$from
while [ "$k" -lt "$last" ]; do
    if [ "$count" -gt 1 ]; then
        echo "fault-native-vm: shard $k of $shards"
        cat "$work/$arch.$k.log"
    fi
    code=$(sed -n 's/.*fault-native-vm: exit \([0-9]*\).*/\1/p' "$work/$arch.$k.log" | tail -n 1)
    if [ "${code:-1}" != 0 ]; then status=1; fi
    k=$((k + 1))
done
exit "$status"
