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
| `--host-dir DIR` | optional; each file name (minus `.caddy`) is a full host name; a name without a dot is ignored |
| `--lan-dir SUFFIX=DIR` | optional, repeatable; each subdir `X` of `DIR` allows `X.SUFFIX`. For internal apps: the web server must still refuse outside clients |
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
  (`-A` pins only, `-e 0|1` enforce, `-m 0|1|2|3|4` mode, `-l MASK` log mask). It always writes
  enforce, mode and mask (defaults `-e 1 -m 1 -l trunc`); it refuses a pinned map of another
  shape (see Upgrade).
- `hostgate-load-list PINDIR FILE`: sync the map from the list, then `enforce=1`. It does not touch mode or mask.
- `hostgate-ctl PINDIR stat | enforce 0|1 | mode 0|1|2|3|4 | log MASK`: counters, kill switch
  (`enforce 0` = pass all), split-segment mode, event mask. `stat` ends with `enforce`, `mode`, `log 0x.. names` (stage-1 names with `f:`).
  MASK is `all`, `trunc`, `none`, a number, or verdict names joined by `,`; `NAME` = stage 0 (listener), `f:NAME` = stage 1 (follow-up),
  `n:drop_name` = name-only stage-0 `drop_name` (bit 15).
- `hostgate-log [PINDIR]`: one JSON line per event on stdout (`deploy/systemd/hostgate-log.service`).
- `hostgate-canary HOST:PORT`: connects with an unknown name and fails if it gets an answer.

Note: with `enforce 0` nothing is dropped, but the program cannot see the name of
connections it lets through, so there is no meaningful "count only" mode.

## Split first segments (mode, log)

A first segment that ends before the SNI / Host (a Chrome post-quantum hello is ~1.7 kB, MSS 1452;
a request split across segments) cannot be judged on the listener and passes (`pass_trunc`). With
`mode >= 1` the program keeps the bytes of such a flow (LRU map, 256 flows, up to 4096 bytes or 4
segments) and judges the joined bytes on the accepted socket; the verdict is stored in the socket.
In modes 0-3 Caddy has already accepted the connection, so a denied flow is held by Caddy until its own timeout; mode 4 avoids that (see "Hold").

| mode | split first segment |
|---|---|
| 0 | passes unjudged (log only) |
| 1 | shadow: judged, counted (`drop_name`, `pass_ok2`, ...) and logged, nothing dropped |
| 2 | dropped from the segment that completes a denied name (`drop_flow` for the rest), fail open at the limits |
| 3 | also dropped at the limits (`drop_trunc`: 4096 bytes or 4 segments without a name) |
| 4 | mode 2, and segments without a name are held at the listener: a denied split name is never accepted |

A first skb that already fills the 4096-byte window without a name (a GRO-merged request) gets the limit at once on the listener: `drop_trunc` in mode 3, else `pass_trunc`, logged at stage 1 with `segs` 1, no pending entry.

`enforce 0` overrides the mode: nothing is dropped. Log mask `tcfg[1]`: bits 0-15 = stage-0 (listener) verdicts, bits 16-31 = stage-1 (follow-up) verdicts; `emit()` tests
bit `verdict + 16 * stage`; bit 15 = `n:drop_name`. `all` = 0x7fffffff, `none` = 0. Listener `drop_name` etc. are ~95k events/day on a
busy host, so the default `trunc` = 0x5df08100 logs stage-0 `pass_trunc`, stage-0 `drop_name` **name only** (`n:drop_name`) and, at stage 1,
`drop_name drop_nosni drop_notls drop_nothttp pass_trunc pass_ok2 drop_ooo drop_trunc pass_ooo`. The full stage-0 `drop_name` event (with
the hello bytes) stays opt-in (`drop_name`); with both bits set only the full event is written. Verdicts, in bit order of each half:
`pass_other pass_syn drop_empty pass_ok drop_name drop_nosni drop_notls drop_nothttp pass_trunc pass_nohost
pass_ok2 drop_ooo drop_trunc drop_flow pass_ooo`. A set bit writes one event to the
ring buffer for every such verdict, `drop_ooo` and `drop_flow` included. In shadow mode a `drop_*` event at stage 1 is a would-drop.
A `drop_ooo` event shows the pending state (`segs`, `len` before the out-of-order segment); a `drop_flow` event has no
bytes (`segs` 0, `len` 0) and `plen` = that segment's payload.

### Hold (mode 4, opt-in)

A segment without a name is stored and **dropped** at the listener (`drop_hold`, counter only), so the kernel creates no socket. The next
segment also arrives at the listener, is joined and judged:

- Denied: dropped (`drop_name`), and so is every retransmit (`drop_flow`). The server never accepts, the client gets no byte.
- Allowed: the deciding segment passes (`pass_ok2`), the kernel creates the socket and SACKs it, and the client resends what was held.

Cost: only allowed clients whose name is **not in segment 1** pay. Median ms from send to first reply byte (Linux client, netem, kernel 7.3):

| client | RTT 0: mode 2 / 4 | RTT 20: mode 2 / 4 | RTT 80: mode 2 / 4 |
|---|---|---|---|
| Chrome 159 hello, name in segment 2 | 0.4 / 4.7 | 20.6 / 49.6 | 81.0 / 184.9 |
| Chrome 159 hello, name in segment 1 | 0.4 / 0.4 | 20.6 / 20.6 | 81.0 / 81.0 |
| 5.4 kB request, `Host` beyond the window | 0.2 / 3.7 | 20.4 / 69.6 | 80.6 / 264.8 |
| waits for the ACK of segment 1 before sending more | - | 40.8 / 267.5 | - |
| name in segment 2, SACK off | - | 20.7 / 243.4 | - |

That is 1.25 RTT + 2-4 ms per new connection with SACK, about 225 ms without SACK or for a client that waits. Chrome shuffles its
extensions, so the name is in segment 1 for some connections and segment 2 for others. A hello that GRO merges into one skb pays nothing.

It fails open to mode 2, never to a hang:

- The **first** retransmit of an undecided segment passes and the socket is judged as in mode 2. One, because it already proves the client is
  waiting; a second would only double the client's timeout. A denied flow is marked when it is judged, so its retransmits do not get this pass.
  **Not for junk senders:** a source (IPv4 address or IPv6 /64) that asked for a denied name in the last hour stays held (map `junk`, LRU, 16384
  sources). It is not banned: complete and split requests for a real name are served. Private and loopback sources are never listed.
- No request sock (SYN cookies, or it expired): not held. The kernel would answer a lone segment 2 with a RST.
- `held` table (4096 flows, 70 s each, not an LRU) full: new flows are not held. About 60 half-sent hellos per second keep it full.
- Bytes evicted from `pend` (256 flows), or 4096 bytes / 4 segments without a name: passes unjudged, as in mode 2.

Limits: a client that sends half a hello and retransmits it, or whose segment 2 is lost, still reaches Caddy (then judged as in mode 2) unless it is a
junk sender. A real client that shares its address with a junk sender (carrier NAT, office) hangs if it pauses inside its first request until the
retransmission timeout, or loses segment 2 and its probe. The list trusts the source address, which can be forged: that only removes the exception. Mode 4
stops ordinary split hellos, not someone who aims at it. A complete first segment that the parser cannot decide (over 64 extensions before the
name, hello continued in another TLS record) waits for one retransmit. A new connection on the same address and port within 70 s is taken for the old one if
its sequence number lands within 64 KiB of it (1 in 65536). `enforce 0` holds nothing. The `pass_trunc` event is still logged for a held segment.

What reached the server undecided is a log scan: a stage-0 `pass_trunc` line with `"held":1` was dropped; one with `"resent":1` was held first and then let
through (retransmit, or bytes evicted):
`journalctl -u hostgate-log -o cat --since -1d | grep '"resent":1'`
A line with neither passed the filter but could not be held. In mode 4 that is usually a retransmit after the kernel forgot the half-open connection
(about a minute): it gets a reset and never reaches the server.
There is no separate shadow mode: in mode 1, stage-1 `drop_name` events are the flows mode 4 would stop, and `pass_ok2` events are the allowed clients that would pay.

Holes: mode 2 drops a segment that arrives after a hole (`drop_ooo`) and judges the in-order resend. Shadow (mode 1, or
`enforce 0`) counts and logs the same `drop_ooo` as a would-drop and keeps the flow pending, so up to the first drop it
judges exactly what mode 2 judges, and a fill that completes the name gets the same verdict. **Exception:** the passed
out-of-order bytes are queued by the kernel and handed to the socket once the hole is filled, without passing the hook
again. If the fill reaches them without a name, nothing later can be joined: the flow passes unjudged as `pass_ooo`
(counted, logged at stage 1), where mode 2 would judge the resend. `pass_ooo` is the shadow undercount; closing it would
need the program to copy out-of-order bytes into the pending entry (not done).

`hostgate-log` prints, per event:
`{"t":1734800000,"src":"203.0.113.9","sport":45880,"dport":443,"verdict":"pass_ok2","stage":1,"segs":2,"plen":1440,"len":1646,"rec":1646,"hs":1642,"hex":"160301..."}`
`stage` 0 = judged on the first segment, 1 = on the reassembled bytes; `segs` = segments joined; `plen` = payload of
the first segment; `len` = bytes in `hex` (at most 4096); `rec`/`hs` = TLS record and handshake length (port 443 only).
`hex` is the raw hello or request head. Join to Caddy's access log on `src`+`sport` = `remote_ip`+`remote_port`.
Events are lost when the 256 kB buffer is full; nothing else happens.

A name-only event (stage-0 `drop_name` under `n:drop_name`) has `len` 0, no `hex`/`rec`/`hs`, and the parsed SNI or Host (lowercased, at
most 127 bytes; `""` if the parser rejected it, e.g. too long) in `name`, bytes outside printable ASCII as `\u00XX`:
`{"t":1797877891,"src":"127.0.0.1","sport":42292,"dport":443,"verdict":"drop_name","stage":0,"segs":1,"plen":85,"len":0,"name":"unknown.example.test"}`
That is 150 bytes per line (IPv4, a 20-byte name; ring buffer record 168 bytes). At 30k listener drops/day: ~4.5 MB/day of message text,
roughly 10-15 MB/day in the journal with its per-entry fields (estimate; a full stage-0 event is up to 8 kB of hex per drop).

What is logged by default (`trunc`), per mode:

| mode | listener (stage 0) | follow-up (stage 1) |
|---|---|---|
| any | `drop_name` name only; `pass_trunc` with the first segment; nothing for `pass_ok`, `drop_nosni/notls/nothttp/empty` | - |
| 0 | as above | nothing (not judged) |
| 1 | as above | would-drops `drop_name drop_nosni drop_notls drop_nothttp drop_ooo`, `pass_ok2 pass_trunc pass_ooo`, full bytes |
| 2, 3 | as above | the same as real drops (+ `drop_trunc` in mode 3); `drop_flow` is counted, not logged |

The listener judges in every mode (mode only changes split first segments), so a first-packet drop of an app missing from the allowlist
is always a stage-0 `drop_name` with its name.

### Diagnosis: "a site hangs" (mode 2)

1. `journalctl -u hostgate-log -o cat --since -1h | hostgate/tools/dropped-names.py --allow /run/rb-allowlist/hosts --allow OLD_COPY --caddy-sites /etc/caddy/Caddyfile`
   prints dropped names by count (stage 0 and stage 1); names flagged `allow:`/`caddy:` are real apps that were dropped.
   Bots fill the top of the list with scanners' names; look at the flagged lines.
2. Kill switch while you fix the list: `hostgate-ctl /sys/fs/bpf/hostgate enforce 0` (nothing is dropped, everything is still counted
   and logged; the next list change or restart sets enforce 1 again). Or `mode 1` to stop dropping split first segments only.
3. Fix the app dir / sites dir so `rb-allowlist` publishes the name, then check `hostgate-ctl /sys/fs/bpf/hostgate stat` (enforce 1).

Upgrade to mode 4 on a live host: only `stats` changed size (one more counter), so only its pin must go; `held` is new. No restart, no
unfiltered moment: the attach replaces the program in the existing link, and `names` survives (tested in a VM from the previous build).

```sh
H=/usr/local/lib/hostgate; P=/sys/fs/bpf/hostgate
cp -a $H $H.old                                 # then install the new hostgate-* and hostgate.bpf.o in $H
rm $P/stats                                     # counters restart at 0
$H/hostgate-attach -o $H/hostgate.bpf.o -p $P -e 1 -m 2 -l trunc   # uses the pinned link; same behaviour as before
$H/hostgate-ctl $P mode 4                       # opt in; watch drop_hold, drop_name, pass_ok2 in `stat`
```

The mode is lost at the next start of the unit that attaches: change `-m 2` to `-m 4` there to keep it.
Rollback: `hostgate-ctl $P mode 2`. To the old build: `rm $P/stats $P/held; $H.old/hostgate-attach -o $H.old/hostgate.bpf.o -p $P -e 1 -m 2 -l trunc`
(always with `-m`: an older program treats mode 4 as mode 3).

Upgrade from a build without `pass_ooo`: `stats`, `scratch` and `pend` changed size (earlier the pending-flow, socket and event maps were new). On the first
run with this object `hostgate-attach` fails naming each incompatible pin. Remove them once and restart
(counters reset; `names` and `cfg` are compatible, so the allowlist survives):
`rm /sys/fs/bpf/hostgate/stats /sys/fs/bpf/hostgate/scratch /sys/fs/bpf/hostgate/pend`, then `systemctl restart reverse-bin hostgate-log`.
Name-only events (0x5df08100) change no map: swap `hostgate.bpf.o`, `hostgate-attach`/`-ctl` and `hostgate-log` together and restart
(`systemctl restart reverse-bin hostgate-log`); no pin removal. An old `hostgate-log` prints them with `len` 0 and an empty `hex`.
`tcfg` keeps its definition, but the meaning of `tcfg[1]` changed (two halves); `hostgate-attach` always rewrites it, so no pin removal is needed.

## Socket-activated Caddy ([caddy-idle-exit](https://github.com/tarasglek/caddy-idle-exit))

With socket activation systemd, not Caddy, creates the listeners, and it creates them in the **`.socket` unit's cgroup**; accepted
connections inherit it. So attach there, not to the service (a program on the service cgroup sees nothing and names are unfiltered).
`deploy/systemd/socket-activation/` has the units: `reverse-bin.socket` (`ListenStream=80`, `443`, `ListenDatagram=443`, the attach as
`ExecStartPre=`, so it runs before the listeners exist: no unfiltered window), `reverse-bin.service` (Caddy, no `hostgate.conf` drop-in:
that re-attaches at every wake-up, removes the shared link pin and unfilters the socket) and copies of `rb-allowlist.service` and
`hostgate-log.service` that wait for the socket instead of `Wants=reverse-bin.service` (which would start Caddy at boot).

What it does (VM test, systemd 257, kernel 7.3, mode 2): a denied SNI or Host, junk bytes, a hello without SNI and a bare handshake do not
start Caddy, cold or warm; `DeferAcceptSec=` is not needed (the final ACK has no data, `drop_empty` drops it, the connection never reaches
the accept queue). The program survives Caddy's idle exit, `systemctl restart` of the service, `daemon-reload`/`daemon-reexec`; a socket restart
makes a new cgroup and the unit attaches again (the link pin is removed first: a link to a gone cgroup cannot be updated).
`systemctl restart reverse-bin.socket` also restarts Caddy (`Requires=`).

Limits: in modes 0-3 a denied hello whose first segment ends before the name (split) passes the listener and starts Caddy; the held connection keeps
it up until Caddy gives up on the handshake (about 60 s). Mode 4 (`-m 4` in `reverse-bin.socket`) stops that, at a cost for allowed clients: see "Hold". A request without `Host` (HTTP/1.0) passes (`pass_nohost`). UDP 443 is not
filtered: a denied name over HTTP/3 starts Caddy. Until the first list is loaded `enforce` is 0 and nothing is dropped.

## Build and test

- Daemon + unit tests (static, OCaml 4.14, inotify 2.6, bos 0.3.0 on alpine):
  `docker build --target bin -o type=local,dest=bin .`
- Daemon integration test: `test/integration.sh bin/rb-allowlist`
- Kernel tools: `make -C hostgate` (clang, libbpf static)
- Kernel tests run as root in a KVM VM with the host kernel:
  `HOSTGATE_VM_BASE=base.cpio.gz hostgate/vm/vmrun.sh sync|matrix|e2e|trunc|ctl|reorder|hold|junk|holdlat|fsm|fsm-mutants`
  (`fsm`: model trace replay, see `hostgate/fsm/README.md`; `fsm-mutants` needs `hostgate/fsm/mutants.sh` first; `holdlat`: latency table of "Hold"; the model does not cover mode 4)
  (base = busybox, python3, curl, openssl, ss, ip initramfs; not included).
- Socket activation (docker, bsdtar, a static Caddy with idle_exit; real systemd 257 as PID 1, Debian 13 rootfs from `hostgate/vm/sockact.Dockerfile`):
  `CADDY_BIN=caddy hostgate/vm/sockact-run.sh` (log: `hostgate/logs/sockact.log`).
- Split-first-segment report (root): `hostgate/tools/trunc-report.py ACCESS_LOG [--since ...]`.
- Dropped names: `hostgate/tools/dropped-names.py [--allow FILE]... [--caddy-sites FILE]... < hostgate-log JSON`
  (test: `python3 -I hostgate/tests/dropped_names_test.py`, host, no VM).
- systemd units: `deploy/systemd/` (reverse-bin drop-in attaches on each start; `rb-allowlist.service`, `hostgate-log.service`).
  Kill switch: `hostgate-ctl /sys/fs/bpf/hostgate enforce 0` (until the next list change or restart).

## See also

[caddy-idle-exit](https://github.com/tarasglek/caddy-idle-exit): Caddy exits when idle and systemd socket activation starts it again.
hostgate keeps junk names from waking it; see "Socket-activated Caddy" above for where to attach.

## License

MIT
