#!/usr/bin/env bash
# Boot a disposable, diskless x86_64 VM. No host BPF privileges or network
# access inside the guest. Run from the repository root after building.
#
# RESULTS=path appends the guest's machine-readable result lines (JSON, one
# per line) and a final host line with the verdict, also on failure.
# Bench mode: BENCH_REPS, BENCH_SWITCH_ROUNDS, BENCH_CPU_ROUNDS and
# BENCH_CONFIGS (space-separated) override the guest defaults; without KVM
# it falls back to TCG and labels its results so.
set -euo pipefail
version=${1:?usage: kernel-vm.sh 5.15|6.1|6.8|7.0 [smoke|compare|bench]}
mode=${2:-smoke}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{bin,dev,proc,sys,run,tmp,usr/bin}
ubuntu=https://mirrors.edge.kernel.org/ubuntu/pool/main/l/linux-signed
case "$version" in
    5.15)
        distro=Ubuntu
        url=$ubuntu/linux-image-5.15.0-25-generic_5.15.0-25.25_amd64.deb
        hash=ad56f8c442a54d4f5ff2dff010d00321d53e32b543f3a92f3ba4e042d20a71da ;;
    6.1)
        distro=Debian
        url=https://deb.debian.org/debian/pool/main/l/linux-signed-amd64/linux-image-6.1.0-47-cloud-amd64_6.1.170-3_amd64.deb
        hash=139e51253b0d93db1ba3eb87707f76f3c5a7d83a50a5e5aacbda010ad21bd73a ;;
    6.8)
        distro=Ubuntu
        url=$ubuntu/linux-image-6.8.0-31-generic_6.8.0-31.31_amd64.deb
        hash=fd2ed023c84163e62c73d3b7b613a9b004bd31e335641c23d42bd249e489fbe6 ;;
    7.0)
        distro=Ubuntu
        url=$ubuntu/linux-image-7.0.0-14-generic_7.0.0-14.14_amd64.deb
        hash=e08c352cfca2fdef34f216cb67dae41712abfc8d76e983d8608f95486aa2ee6b ;;
    *) echo "Unsupported kernel $version" >&2; exit 2 ;;
esac
package=${KERNEL_DEB:-$work/kernel.deb}
if [[ -z ${KERNEL_DEB:-} ]]; then
    if ! curl -fsSL --retry 3 --max-time 120 "$url" -o "$package"; then
        # Debian rotates point releases out of its main archive.
        [[ $version == 6.1 ]] || exit 1
        curl -fsSL --retry 3 --max-time 120 https://snapshot.debian.org/file/59315643a005c24f16398359ae58fcc5a4826cd2 -o "$package"
    fi
fi
printf '%s  %s\n' "$hash" "$package" | sha256sum -c -
dpkg-deb -x "$package" "$work/kernel"

# Copy the executable and the loader and libraries it actually uses.
install_program() {
    local src=$1 dest=$2 lib
    install -m755 "$src" "$root/$dest"
    while read -r lib; do
        if [[ ! -e $root$lib ]]; then
            cp -L --parents "$lib" "$root"
        fi
    done < <(ldd "$src" 2>/dev/null | awk '/=> \// {print $3} $1 ~ /^\// {print $1}')
}
install_program "$(command -v busybox)" bin/busybox
ln -s busybox "$root/bin/sh"
for binary in blackbox blackboxd blackbox-bench; do
    install_program "target/release/$binary" "bin/$binary"
done
install -m644 "${BLACKBOX_BPF_OBJECT:-blackbox-bpf.o}" "$root/blackbox-bpf.o"
# The block I/O test needs a loop device; Debian builds the driver as a module.
loop_module=$(find "$work/kernel/lib/modules" -name loop.ko 2>/dev/null | head -n1 || true)
if [[ -n $loop_module ]]; then
    install -m644 "$loop_module" "$root/loop.ko"
fi
install_program /usr/bin/python3 usr/bin/python3
stdlib=$(/usr/bin/python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
tar -C / --exclude='__pycache__' --exclude='site-packages' --exclude='dist-packages' -cf - "${stdlib#/}" | tar -C "$root" -xf -
# ctypes needs libffi for the independent perf_event_open listeners.
ctypes=$(/usr/bin/python3 -c 'import _ctypes; print(_ctypes.__file__)')
install_program "$ctypes" "${ctypes#/}"
cp scripts/ci/kernel-test.py "$root/"
case "$mode" in
    smoke) ;;
    compare|bench)
        perf=${PERF:-$(command -v perf || true)}
        if [[ $mode == compare || $(head -c4 "$perf" 2>/dev/null) == $'\x7fELF' ]]; then
            install_program "$perf" usr/bin/perf
        else
            # bench.sh only adds a context-switch count when perf exists.
            echo "No native perf binary: bench runs without its switch count" >&2
        fi
        if [[ $mode == compare ]]; then
            install_program "${RUNQLAT:-/usr/sbin/runqlat-libbpf}" usr/bin/runqlat
            cp scripts/ci/compare.py "$root/"
        else
            for tool in bash taskset date getconf; do
                install_program "$(command -v "$tool")" "usr/bin/$tool"
            done
            cp scripts/bench.sh "$root/"
        fi ;;
    *) echo "Unknown test $mode" >&2; exit 2 ;;
esac
accel=(-accel tcg -cpu max)
accel_name=tcg
if [[ -w /dev/kvm && ${TCG:-0} != 1 ]]; then
    accel=(-accel kvm -cpu host)
    accel_name=kvm
elif [[ $mode == compare ]]; then
    echo "Timing comparisons require KVM" >&2
    exit 1
elif [[ $mode == bench ]]; then
    echo "No usable /dev/kvm: benchmarking under TCG, results are labelled tcg" >&2
fi
printf '%s\n' "$version" "$mode" "$accel_name" > "$root/test-args"
if [[ $mode == bench ]]; then
    # Defaults sized for KVM; software emulation runs each round far slower.
    if [[ $accel_name == kvm ]]; then
        reps=7 switch_rounds=100000 cpu_rounds=200000
    else
        reps=5 switch_rounds=10000 cpu_rounds=20000
    fi
    {
        echo "reps=${BENCH_REPS:-$reps}"
        echo "switch_rounds=${BENCH_SWITCH_ROUNDS:-$switch_rounds}"
        echo "cpu_rounds=${BENCH_CPU_ROUNDS:-$cpu_rounds}"
        echo "configs=${BENCH_CONFIGS:-}"
    } > "$root/bench-args"
fi
cat > "$root/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t tmpfs -o size=384m tmpfs /tmp
mount -t sysfs sysfs /sys
mount -t debugfs debugfs /sys/kernel/debug
mount -t tracefs tracefs /sys/kernel/tracing
mount -t cgroup2 cgroup2 /sys/fs/cgroup
hostname blackbox-test
export BLACKBOX_BPF_OBJECT=/blackbox-bpf.o
export BIN_DIR=/bin
ulimit -l unlimited
if python3 -u /kernel-test.py; then
    echo BLACKBOX_VM_PASS
else
    echo BLACKBOX_VM_FAIL
fi
poweroff -f
INIT
chmod +x "$root/init"
(cd "$root" && find . -print0 | cpio --quiet --null -o -H newc | gzip -1 > "$work/initrd.gz")
echo "Booting $version ($mode, ${accel[*]})"
if [[ $mode == bench ]]; then default_timeout=2400; else default_timeout=240; fi
vm_status=0
timeout "${VM_TIMEOUT:-$default_timeout}" qemu-system-x86_64 "${accel[@]}" -smp 4 -m 1024 -nodefaults \
    -no-reboot -display none -serial stdio -monitor none -nic none \
    -kernel "$work/kernel"/boot/vmlinuz-* -initrd "$work/initrd.gz" \
    -append 'console=ttyS0 quiet panic=-1 rdinit=/init' | tr -d '\r' | tee "$work/log" || vm_status=$?
pass=false
if [[ $vm_status == 0 ]] && grep -qx BLACKBOX_VM_PASS "$work/log"; then
    pass=true
fi
if [[ -n ${RESULTS:-} ]]; then
    {
        sed -n 's/^BLACKBOX_RESULT //p' "$work/log"
        printf '{"kind": "vm", "kernel": "%s", "mode": "%s", "accel": "%s", "distro": "%s", "package": "%s", "pass": %s}\n' \
            "$version" "$mode" "$accel_name" "$distro" "$(basename "$url" .deb)" "$pass"
    } >> "$RESULTS"
fi
[[ $pass == true ]]
