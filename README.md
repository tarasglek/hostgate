# rb-allowlist + hostgate

Keep traffic for host names you don't serve away from your web server, in the kernel.

- **rb-allowlist** (OCaml daemon) watches an apps dir and a sites dir with inotify and
  writes the allowed host names to one file. After each change it runs `--exec` commands.
- **hostgate** (eBPF, `cgroup_skb/ingress`) is attached to the web server's cgroup. For
  listening sockets on ports 80/443 it reads the first data segment (HTTP `Host` or TLS SNI)
  and looks the name up in a pinned BPF hash map. Unknown names, non-HTTP/TLS bytes and
  empty handshakes are dropped: no RST, the client hangs until its own timeout, and the
  server never `accept()`s. QUIC (UDP 443) is not filtered.

## Example

```
/var/lib/reverse-bin/apps/blog/    -> blog.example.dev
/var/lib/reverse-bin/apps/www/     -> www.example.dev, example.dev
/etc/reverse-bin/sites.d/a.example.net.caddy  -> a.example.net
/etc/default/reverse-bin: DOMAIN_SUFFIX=example.dev
```

```
rb-allowlist \
  --suffix-from /etc/default/reverse-bin \
  --app-dir /var/lib/reverse-bin/apps \
  --host-dir /etc/reverse-bin/sites.d \
  --list /run/rb-allowlist/hosts \
  --exec "hostgate-load-list /sys/fs/bpf/hostgate /run/rb-allowlist/hosts"
```

| Flag | Meaning |
|---|---|
| `--suffix-from FILE` | env file holding `DOMAIN_SUFFIX=` |
| `--app-dir DIR` | each subdir `X` allows `X.<suffix>`; `www` also allows the bare suffix |
| `--host-dir DIR` | optional; each file name (minus `.caddy`) is a full host name |
| `--list FILE` | output: sorted names, one per line, replaced atomically |
| `--exec 'CMD ARG…'` | run after each change, in order; split on spaces, no shell |

## Semantics

- Arm watches, then full scan, publish, run `--exec`. Any event (including queue
  overflow) means a full rescan; publish and exec only if the list changed.
- Any error (scan, watched dir deleted or moved, an `--exec` command failing) prints
  one line and exits 1. A failed scan never publishes. Let systemd restart it.
- While it is down, the kernel keeps the last list: existing names work, new ones hang.
- `hostgate-load-list` adds missing names before deleting stale ones, so an unchanged
  name is never missing from the map, then sets `enforce=1`.

## Tools

- `hostgate-attach`: load `hostgate.bpf.o`, pin prog and maps, attach to a cgroup
  (`-A` pins only, `-e 0|1` initial enforce).
- `hostgate-load-list PINDIR FILE`: sync the map from the list.
- `hostgate-ctl PINDIR stat | enforce 0|1`: counters, kill switch (`enforce 0` = pass all).
- `hostgate-canary HOST:PORT`: connects with an unknown name and fails if it gets an answer.

Note: with `enforce 0` nothing is dropped, but the program cannot see the name of
connections it lets through, so there is no meaningful "count only" mode.

## Build and test

- Daemon + unit tests (static, OCaml 4.14, inotify 2.6, bos 0.3.0 on alpine):
  `docker build --target bin -o type=local,dest=bin .`
- Daemon integration test: `test/integration.sh bin/rb-allowlist`
- Kernel tools: `make -C hostgate` (clang, libbpf static)
- Kernel tests run as root in a KVM VM with the host kernel:
  `HOSTGATE_VM_BASE=base.cpio.gz hostgate/vm/vmrun.sh sync|matrix|e2e`
  (base = busybox, python3, curl, openssl, ss, ip initramfs; not included).
- systemd units: `deploy/systemd/` (reverse-bin drop-in attaches on each start; `rb-allowlist.service`).
  Kill switch: `hostgate-ctl /sys/fs/bpf/hostgate enforce 0` (until the next list change or restart).

## License

MIT
