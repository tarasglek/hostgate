#!/bin/bash
# usage: CADDY_BIN=/path/to/caddy hostgate/vm/sockact-run.sh [TEST.py [timeout_s]]
# Boots a KVM VM (host kernel, Debian 13 rootfs from sockact.Dockerfile as initramfs) with real systemd as PID 1, runs hostgate/tests/sockact.py
# (or TEST.py) as root from a oneshot unit, powers off. Needs docker, bsdtar, cpio, qemu, `make -C hostgate` done, a static Caddy with idle_exit
# (build: cd caddy-idle-exit/test && CGO_ENABLED=0 go build -o $CADDY_BIN ./caddy). No disk, no network but lo.
# Output: hostgate/logs/NAME.log. Exit 1 if the log has a FAIL line, the VM did not finish, or the test exited non-zero.
set -e
K=$(cd "$(dirname "$0")/.." && pwd); R=$(cd "$K/.." && pwd)
T=$(realpath "${1:-$K/tests/sockact.py}"); TO=${2:-900}; N=$(basename "$T" .py)
CADDY=${CADDY_BIN:?set CADDY_BIN to a static caddy with idle_exit}
KERNEL=${HOSTGATE_VM_KERNEL:-/boot/vmlinuz-$(uname -r)}
mkdir -p "$K/logs"
O=$(mktemp -d); chmod 755 $O; trap 'rm -rf $O' EXIT
IMG=hostgate-sockact-rootfs
docker build -q -t $IMG -f "$K/vm/sockact.Dockerfile" "$K/vm" >/dev/null
ID=$(docker image inspect -f '{{.Id}}' $IMG | cut -c8-19); ROOTFS=${TMPDIR:-/tmp}/hostgate-sockact-$ID.cpio
if [ ! -s $ROOTFS ]; then c=$(docker create $IMG); docker export $c | bsdtar --format newc --exclude .dockerenv -cf $ROOTFS.part @-; docker rm $c >/dev/null; mv $ROOTFS.part $ROOTFS; fi
S=$O/stage; L=$S/usr/local/lib/hostgate; mkdir -p $S/tests $L $S/usr/local/bin $S/deploy $S/etc/systemd/system
cp -r "$K"/tests/. $S/tests/; cp "$T" $S/tests/; cp -r "$R"/deploy/systemd/. $R/deploy/sysusers-rb-allowlist.conf $S/deploy/
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=poc.test -addext subjectAltName=DNS:poc.test,DNS:*.test -days 1 -keyout $S/tests/key.pem -out $S/tests/cert.pem 2>/dev/null
cp "$K"/build/{hostgate-attach,hostgate-load-list,hostgate-canary,hostgate-log,hostgate-ctl,hostgate.bpf.o} $L/
for b in attach load-list canary log ctl; do ln -s ../lib/hostgate/hostgate-$b $S/usr/local/bin/hostgate-$b; done
cp "$CADDY" $S/usr/local/bin/caddy
# INET_DIAG is a module in the host kernel (the rootfs has none): the test loads these three to read the cgroup id of a listener
mkdir -p $S/usr/lib/hostgate-vm; for m in inet_diag tcp_diag udp_diag; do cp /lib/modules/${KERNEL##*vmlinuz-}/kernel/net/ipv4/$m.ko $S/usr/lib/hostgate-vm/; done
cat > $S/etc/systemd/system/sockact-test.service <<EOS
[Unit]
Description=hostgate socket activation test
After=basic.target
[Service]
Type=oneshot
WorkingDirectory=/tests
ExecStart=/bin/sh -c 'echo "=== sockact boot: \$(uname -r) \$(systemctl --version | head -1)"; python3 /tests/$N.py; rc=\$?; echo "=== sockact done rc=\$rc"; python3 -c "import termios; termios.tcdrain(1)"; exec systemctl poweroff -ff'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
[Install]
WantedBy=multi-user.target
EOS
mkdir -p $S/etc/systemd/system/multi-user.target.wants; ln -s ../sockact-test.service $S/etc/systemd/system/multi-user.target.wants/
(cd $S && find . | cpio -o -H newc -R 0:0 --quiet) > $O/overlay.cpio
cat $ROOTFS $O/overlay.cpio | gzip -1 > $O/full.gz
timeout $TO qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 3072 -display none -monitor none -no-reboot \
  -kernel "$KERNEL" -initrd $O/full.gz \
  -append "console=ttyS0 loglevel=3 panic=-1 rdinit=/lib/systemd/systemd quiet systemd.show_status=no systemd.log_level=warning" \
  -serial file:"$K/logs/$N.serial" -nic none || echo "qemu rc=$? (124=timeout)"
tr -d '\r' < "$K/logs/$N.serial" > "$K/logs/$N.log"; rm -f "$K/logs/$N.serial"
grep -c '^PASS' "$K/logs/$N.log" | sed 's/^/pass lines: /' || true
! grep -q '^FAIL' "$K/logs/$N.log" && grep -q '^=== sockact done rc=0' "$K/logs/$N.log"
