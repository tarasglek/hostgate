# Root filesystem for hostgate/vm/sockact-run.sh: Debian 13 with real systemd (PID 1 in the VM), no network but lo.
# Exported with `docker export` and booted as an initramfs; nothing in here is run by docker itself.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus python3 curl iproute2 bpftool openssl procps ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask systemd-networkd.service systemd-resolved.service systemd-timesyncd.service getty@.service serial-getty@.service console-getty.service systemd-modules-load.service \
         systemd-logind.service systemd-udevd.service systemd-udev-trigger.service apt-daily.timer apt-daily-upgrade.timer dpkg-db-backup.timer e2scrub_all.timer fstrim.timer \
    && systemctl set-default multi-user.target
