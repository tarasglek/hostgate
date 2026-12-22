#!/bin/bash
# usage: hostgate/vm/vmrun.sh TESTNAME [timeout_s]
# Runs hostgate/tests/TESTNAME.sh as root inside a KVM VM (host kernel, busybox+python initramfs) with hostgate-load-list, hostgate-canary,
# hostgate-attach and hostgate.bpf.o shipped (run `make -C hostgate` first). Output: hostgate/logs/TESTNAME.log. Exit 1 if the log has a FAIL line,
# the VM did not finish, or the test script exited non-zero (a crash prints no FAIL line).
# Base image (busybox, python3, curl, openssl, ss, ip, goclient): $HOSTGATE_VM_BASE, required.
set -e
K=$(cd "$(dirname "$0")/.." && pwd)
N=$1; TO=${2:-600}
BASE=${HOSTGATE_VM_BASE:?set HOSTGATE_VM_BASE to a busybox+python3 initramfs (cpio.gz)}
KERNEL=${HOSTGATE_VM_KERNEL:-/boot/vmlinuz-$(uname -r)}
mkdir -p "$K/logs"
O=$(mktemp -d); chmod 755 $O; mkdir -p $O/tests $O/usr/bin
cp -r "$K"/tests/. $O/tests/;
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=poc.test -days 1 -keyout $O/tests/key.pem -out $O/tests/cert.pem 2>/dev/null; cp "$K"/build/hostgate.bpf.o $O/tests/; if [ -d "$K/build/mutants" ]; then mkdir -p $O/tests/mutants; cp "$K"/build/mutants/*.bpf.o $O/tests/mutants/; fi
cp "$K"/build/{hostgate-attach,hostgate-load-list,hostgate-canary,hostgate-log,hostgate-ctl} $O/usr/bin/; [ -x "$K/../bin/rb-allowlist" ] && cp "$K/../bin/rb-allowlist" $O/usr/bin/; ln -s busybox $O/usr/bin/sh
# netem (a module in the host kernel, no tc in the base image) for tests/holdlat.py: loaded by finit_module, qdisc added by netlink
M=/lib/modules/${KERNEL##*vmlinuz-}/kernel/net/sched/sch_netem.ko; if [ -f $M ]; then mkdir -p $O/usr/lib/hostgate-vm; cp $M $O/usr/lib/hostgate-vm/; fi
cp "$K"/vm/init $O/init; chmod +x $O/init
(cd $O && find . | cpio -o -H newc --quiet | gzip -1 > ../ov.$$.gz); cat "$BASE" $O/../ov.$$.gz > $O/../full.$$.gz
timeout $TO qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 3072 -display none -monitor none -no-reboot \
  -kernel "$KERNEL" -initrd $O/../full.$$.gz \
  -append "console=ttyS0 loglevel=3 panic=-1 rdinit=/init hostgate.test=$N" \
  -serial file:"$K/logs/$N.serial" -nic none || echo "qemu rc=$? (124=timeout)"
rm -rf $O $O/../ov.$$.gz $O/../full.$$.gz
tr -d '\r' < "$K/logs/$N.serial" > "$K/logs/$N.log"; rm -f "$K/logs/$N.serial"
grep -c '^PASS' "$K/logs/$N.log" | sed 's/^/pass lines: /'
! grep -q '^FAIL' "$K/logs/$N.log" && grep -q '^=== hostgate-vm done rc=0' "$K/logs/$N.log"
