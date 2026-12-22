"""hostgate with a socket-activated Caddy (caddy-idle-exit), real systemd as PID 1 in the VM (hostgate/vm/sockact-run.sh).
Where must the program be attached? systemd creates the listeners (in the .socket unit's cgroup), Caddy only accepts. Working setup first (units from
deploy/systemd/socket-activation/), then the configurations that fail, each with the observable that proves it. A client that "got nothing" is always
paired with a hostgate counter (the packet was seen and dropped) and the Caddy start counter, never with a sleep."""
from sd import *

SOCKCG = '/system.slice/reverse-bin.socket'; SVCCG = '/system.slice/reverse-bin.service'

def exit_idle(label):
    """Caddy exits by itself after its idle timeout: wait on the process (pidfd), then the unit must be inactive."""
    w = wait_exit(15)
    check(label + ': Caddy exits when idle', w is not None and w >= 0 and show(SVC, 'ActiveState')['ActiveState'] == 'inactive', (w, show(SVC, 'ActiveState')))

def dropped(label, kind, name, key='drop_name', warm=False, **kw):
    """one client whose name is not allowed: nothing comes back, hostgate counted the drop, Caddy was not started (cold) / saw nothing new (warm)."""
    b = snap(); got, _ = talk(kind, name, **kw)
    d = wait_stat(b['st'], key); a = snap(); info(label, b, a)
    check(label + ': client gets nothing', got == b'', got[:12])
    check(label + ': hostgate counted %s' % key, d is not None, fmtd(sdelta(b['st'], a['st'])))
    check(label + ': Caddy not (re)started', a['n'] == b['n'] and (warm or a['active'] == 'inactive'), (b['n'], a['n'], a['active']))

def answered(label, kind, name, warm=False, **kw):
    """the same client in a configuration that does not filter: Caddy answers (and was started if it was down)."""
    b = snap(); got, _ = talk(kind, name, **kw); a = snap(); info(label, b, a)
    check(label + ': client is answered by Caddy', got != b'', got[:12])
    check(label + ': hostgate counted no drop', not {k for k in sdelta(b['st'], a['st']) if k.startswith('drop_name')}, fmtd(sdelta(b['st'], a['st'])))
    check(label + ': Caddy %s' % ('up' if warm else 'started'), a['n'] == b['n'] + (0 if warm else 1), (b['n'], a['n']))

def allowed(label, kind, proto='http1.1', n_start=1):
    b = snap(); r = curl(kind, OKN, proto); a = snap(); info(label, b, a, 'curl %s v%s %.0f ms' % (r['code'], r['ver'], r['t'] * 1e3))
    check(label + ': served', r['rc'] == 0 and r['code'] == '200' and r['body'].startswith(kind), r)
    check(label + ': Caddy started %d time(s)' % n_start, a['n'] - b['n'] == n_start, (b['n'], a['n']))
    return r

def both_dropped(label, **kw):
    dropped(label + ' denied SNI :443', 'tls', BADN, **kw); dropped(label + ' denied Host :80', 'http', BADN, **kw)

# ---------------------------------------------------------------------------------------------------------------------------------------------
print('=== versions: %s | %s | %s | %s' % (sh('uname -r').strip(), sh('systemctl --version | head -1').strip(), sh('curl -V | head -1').strip()[:60], sh('caddy version').strip()))
check('curl has HTTP/3', 'HTTP3' in sh('curl -V'))

# ---------- the working setup: hostgate attached to the .socket unit's cgroup, ExecStartPre= ----------
reset(); install()
rc, out = start_socket()
check('socket unit starts (attach, load list, then listen)', rc == 0, out)
# intent: the listeners are in the socket unit's cgroup (not init.scope, not the service), so that is where the program has to be attached.
check('listeners tcp80 tcp443 udp443 are in the .socket cgroup', (listener_cg(80), listener_cg(443), listener_cg(443, 17)) == (SOCKCG,) * 3, (listener_cg(80), listener_cg(443), listener_cg(443, 17)))
check('hostgate is attached to the .socket cgroup only', hg_cgs() == [SOCKCG], hg_cgs())
check('pinned link points at the .socket cgroup id', link_cg() == ino(cg(SOCK)), (link_cg(), ino(cg(SOCK))))
check('list loaded: enforce 1, mode 2', (enforce(), mode_get()) == (1, 2), (enforce(), mode_get()))
check('socket start does not start Caddy', starts() == 0 and show(SVC, 'ActiveState')['ActiveState'] == 'inactive')

# intent: a name that is not allowed is dropped on the cold first connection, and nothing wakes Caddy: not a denied SNI or Host, not junk bytes,
# not a hello without SNI, not a bare handshake (the final ACK has no data: drop_empty, so the connection never reaches the accept queue).
both_dropped('cold')
dropped('cold junk bytes :443', 'tls', None, key='drop_notls', data=b'\x00\x01\x02GARBAGE\r\n' * 8)
dropped('cold junk bytes :80', 'http', None, key='drop_nothttp', data=b'\x00\x01\x02GARBAGE\r\n' * 8)
dropped('cold TLS hello without SNI', 'tls', None, key='drop_nosni', data=mk.hello(mk.std_exts()))
b = snap(); s = csock(443, 4, 3); w = wait_stat(b['st'], 'drop_empty'); r, _, _ = select.select([s], [], [], 1.0); s.close(); a = snap()
check('cold bare handshake held 1 s: final ACK dropped, Caddy not started', w is not None and not r and a['n'] == 0, (fmtd(sdelta(b['st'], a['st'])), a['n']))
# intent: positive barrier: every junk client above started nothing, and one allowed request starts Caddy exactly once.
allowed('cold allowed https (barrier)', 'https')
exit_idle('after allowed https')
# intent: with Caddy running the same junk is still dropped by the listener filter (a held keep-alive connection keeps Caddy up).
h = hold_http(); both_dropped('warm', warm=True)
allowed('warm allowed https', 'https', n_start=0); h.close(); exit_idle('after warm')

# intent: allowed names work cold for http, h1, h2, h3 and Caddy exits after each; a first segment that is too short to hold the name still works.
for lab, kind, proto in (('http', 'http', 'http1.1'), ('https h1', 'https', 'http1.1'), ('https h2', 'https', 'h2'), ('https h3', 'https', 'h3')):
    r = allowed('cold allowed ' + lab, kind, proto); exit_idle('after ' + lab)
    check(lab + ': protocol version', r['ver'] == {'http1.1': '1.1', 'h2': '2', 'h3': '3'}[proto], r['ver'])
for kind, split in (('tls', 20), ('http', 6)):
    b = snap(); got, _ = talk(kind, OKN, split=split); a = snap(); info('allowed %s hello split after %d bytes' % (kind, split), b, a)
    check('allowed %s split first segment: answered' % kind, got != b'' and a['n'] == b['n'] + 1 and sdelta(b['st'], a['st']).get('pass_ok2') == 1, (got[:8], fmtd(sdelta(b['st'], a['st']))))
    exit_idle('after split ' + kind)

# intent: known limits, so nobody reads this setup as stronger than it is. (1) a denied hello whose first segment ends before the name passes the
# listener (it cannot be judged) and starts Caddy; the follow-up segments are dropped (drop_flow). The client closes with RST so Caddy goes idle.
b = snap(); got, s = talk('tls', BADN, split=20, hold=True); ok = wait_starts(b['n'] + 1); a = snap(); info('denied hello split after 20 bytes', b, a)
check('split denied hello: first segment passes, Caddy started once, client gets nothing', ok and got == b'', (ok, got[:8]))
check('split denied hello: later segment dropped (drop_flow)', wait_stat(b['st'], 'drop_flow') is not None, fmtd(sdelta(b['st'], stats())))
s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close(); exit_idle('after split denied hello (RST)')
# (2) UDP 443 is not filtered: a denied name over HTTP/3 starts Caddy and is answered.
b = snap(); r = subprocess.run(['curl', '-s', '-k', '-m', '8', '--http3-only', '--resolve', '%s:443:127.0.0.1' % BADN, 'https://%s/' % BADN], capture_output=True, text=True); a = snap(); info('denied name over h3', b, a)
check('denied name over QUIC wakes Caddy, hostgate sees nothing', r.returncode == 0 and a['n'] == b['n'] + 1 and not {k for k in sdelta(b['st'], a['st']) if k != 'pass_other'}, (r.returncode, fmtd(sdelta(b['st'], a['st']))))
exit_idle('after denied h3')

# ---------- mode 4: a split name is judged before a child exists ----------
# intent: the limit above is the mode-2 behaviour (kept as the control below). In mode 4 the first segment without a name is held (dropped) at the
# listener, the second decides: denied -> no child, no accept, Caddy is not started and the client never gets a byte, not even after its retransmits;
# allowed -> served, Caddy started once. Real kernel clients, ONE write each (real Chrome 159 PQ hello with the name in segment 2 / a request with the Host
# after 1500 bytes of User-Agent), segmented by the stack at MTU 1492 with GSO off, back to back.
FIXN = 'allowed0001.example.test'; BADF = 'denied00001.example.test'
LATE = bytes.fromhex(open('/tests/fixtures/chrome159-tls-late.hex').read().strip())
check('fixture: real Chrome hello with the name at byte 1800 (segment 2)', LATE.find(FIXN.encode()) == 1800 and len(LATE) == 1838)
def set_mode(m): Map.get('tcfg').idx_update(0, m)
def split_payload(kind, name):
    if kind == 'tls': return LATE.replace(FIXN.encode(), name.encode())
    return b'GET / HTTP/1.1\r\nUser-Agent: ' + b'x' * 1500 + b'\r\nHost: ' + name.encode() + b'\r\n\r\n'
def rst_close(s): s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()
wr(HOSTS, OKN + '\n' + FIXN + '\n'); out = sh('hostgate-load-list %s %s 2>&1' % (PIN, HOSTS)); check('list: ok.test and the fixture name', enforce() == 1, out)
sh('ip link set lo mtu 1492'); lo_gso(0)

def split_denied(kind, m):
    set_mode(m); b = snap(); s = csock(PORT[kind], 4, 3); s.sendall(split_payload(kind, BADF))
    if m == 4: d = wait_stat(b['st'], 'drop_flow', 2, 4.0)   # segment 1 held, segment 2 denied; then the RTO retransmits (0.2 s, 0.4 s) are dropped too
    else: d = wait_stat(b['st'], 'drop_name') if wait_starts(b['n'] + 1) else None
    r, _, _ = select.select([s], [], [], 0); a = snap(); sd = sdelta(b['st'], a['st']); lab = 'mode %d denied split %s' % (m, kind); info(lab, b, a)
    check(lab + ': client gets no byte', d is not None and not r, (d, r))
    if m == 4:
        check(lab + ': segment 1 held, name denied, retransmits dropped; Caddy not started', sd.get('drop_hold') == 1 and sd.get('drop_name') == 1 and sd.get('drop_flow', 0) >= 2 and not sd.get('pass_trunc')
              and a['n'] == b['n'] and a['active'] == 'inactive', (fmtd(sd), a['n'], a['active']))
    else:
        check(lab + ': the same client wakes Caddy once (segment 1 passes the listener, only the child drops the rest)', sd.get('pass_trunc') == 1 and sd.get('drop_name') == 1 and not sd.get('drop_hold')
              and a['n'] == b['n'] + 1, (fmtd(sd), b['n'], a['n']))
    rst_close(s)
    if m != 4: exit_idle('after ' + lab)

def split_allowed(kind, m, reps):
    lat = []
    for i in range(reps):
        set_mode(m); b = snap(); s = csock(PORT[kind], 4, 6); t0 = time.perf_counter(); s.sendall(split_payload(kind, FIXN))
        r, _, _ = select.select([s], [], [], 6); dt = time.perf_counter() - t0; got = s.recv(64) if r else b''; a = snap(); sd = sdelta(b['st'], a['st']); lab = 'mode %d allowed split %s' % (m, kind); lat.append(dt)
        info(lab, b, a, '%.0f ms' % (dt * 1e3))
        check(lab + ': served (%s), Caddy started once' % ('ServerHello' if kind == 'tls' else '200'), got.startswith(b'\x16\x03\x03' if kind == 'tls' else b'HTTP/1.1 200') and a['n'] == b['n'] + 1, (got[:12], b['n'], a['n']))
        check(lab + ': counters', sd.get('pass_ok2') == 1 and sd.get('drop_hold', 0) == (1 if m == 4 else 0) and not any(k.startswith('drop_') and k not in ('drop_hold', 'drop_empty') for k in sd), fmtd(sd))   # drop_empty: the handshake ACK, as in every cold start
        rst_close(s); exit_idle('after ' + lab)
    say('cold latency, %s mode %d: %s ms (client sendall to first byte, includes the Caddy start)' % (kind, m, ' '.join('%.0f' % (x * 1e3) for x in lat)))

for m in (2, 4):
    for kind in ('tls', 'http'): split_denied(kind, m)
for m in (2, 4):
    split_allowed('tls', m, 3); split_allowed('http', m, 1)
set_mode(2); sh('ip link set lo mtu 65536'); lo_gso(1); wr(HOSTS, OKN + '\n'); sh('hostgate-load-list %s %s 2>&1' % (PIN, HOSTS))

# intent: the filter outlives Caddy and every unit operation that keeps the socket unit: restart of the service, daemon-reload, daemon-reexec;
# a socket restart (Caddy stopped) makes a new cgroup and the ExecStartPre= attaches to it again.
def still(label, warm=False):
    check(label + ': hostgate on the live .socket cgroup', hg_cgs() == [SOCKCG] and link_cg() == ino(cg(SOCK)), (hg_cgs(), link_cg(), ino(cg(SOCK))))
    both_dropped(label, warm=warm)
h = hold_http(); rc, _ = sc('restart', SVC); h.close(); still('after systemctl restart of the service', warm=True); exit_idle('after service restart')
i0 = ino(cg(SOCK)); rc, out = sc('restart', SOCK); check('socket restart (Caddy stopped)', rc == 0 and ino(cg(SOCK)) != i0, (rc, out, i0, ino(cg(SOCK)))); still('after socket restart')
sc('daemon-reload'); still('after daemon-reload'); sc('daemon-reexec'); still('after daemon-reexec')
allowed('allowed after reload and reexec', 'https'); exit_idle('after reexec')

# ---------- configurations that do not work ----------
# intent: attach on the service cgroup (the old drop-in) does not filter: with socket activation the listeners are in the socket's cgroup and
# accepted connections inherit it. Nothing is attached before the first start, so the first connection starts Caddy unfiltered, and later
# ones are unfiltered too, although the program is attached to the running service.
reset(); mkpins(0, 2); install(socket=socket_no_attach(), dropins=[('reverse-bin.service.d/hostgate.conf', service_dropin_current())])
rc, _ = start_socket(); check('A: plain socket + service drop-in start', rc == 0)
answered('A cold denied SNI (first connection)', 'tls', BADN)
h = hold_http()
check('A: drop-in attached the program to the service cgroup', hg_cgs() == [SVCCG] and (enforce(), mode_get()) == (1, 1), (hg_cgs(), enforce(), mode_get()))
check('A: the listener is not in that cgroup', listener_cg(443) == SOCKCG, listener_cg(443))
answered('A warm denied SNI', 'tls', BADN, warm=True); answered('A warm denied Host', 'http', BADN, warm=True)
h.close(); exit_idle('A')
answered('A cold denied Host (after the program was attached once)', 'http', BADN); exit_idle('A again')

# intent: the attach has to run before the listeners exist. Same one-shot denied client at the same point (ExecStartPost=): with the attach after it
# (ExecStartPost=) Caddy is woken by it once the socket listens; with the attach in ExecStartPre= the client is dropped and nothing starts.
ONE = '/run/oneshot.py'
wr(ONE, "import sys; sys.path.insert(0, '/tests')\nimport socket, mk\ns = socket.create_connection(('127.0.0.1', 443), 3)\ns.sendall(mk.hello(mk.std_exts(name='%s')))\ns.close()\n" % BADN)
pre = [l for l in socket_text().splitlines(True) if l.startswith('ExecStartPre=')]; client = 'ExecStartPost=+/usr/bin/python3 %s\n' % ONE
def sock_with(pre_lines, post_lines): return socket_no_attach().replace('[Install]', ''.join(pre_lines) + ''.join(post_lines) + '\n[Install]')
reset(); mkpins(0, 2); install(socket=sock_with([], [client] + [l.replace('ExecStartPre=', 'ExecStartPost=') for l in pre]))
b = snap(); rc, _ = start_socket(); woke = wait_starts(1); a = snap(); info('gap: client, then attach (both ExecStartPost)', b, a)
check('gap: attach after the listeners exist: the denied client wakes Caddy', rc == 0 and woke and enforce() == 1, (rc, woke)); exit_idle('gap')
reset(); install(socket=sock_with(pre, [client]))
b = snap(); rc, _ = start_socket(); d = wait_stat(b['st'], 'drop_name'); a = snap(); info('no gap: attach (ExecStartPre), then the same client', b, a)
check('no gap: the same denied client is dropped, Caddy not started', rc == 0 and d is not None and a['n'] == 0 and a['active'] == 'inactive', (rc, fmtd(sdelta(b['st'], a['st'])), a['n']))
allowed('no gap: barrier, one allowed request', 'https'); exit_idle('no gap')

# intent: the old drop-in must not be installed together with the socket attach. Its ExecStartPre= removes the shared link pin on the first Caddy
# start (that detaches the program from the socket), it attaches to the service instead and resets mode 2 to 1: from then on names are unfiltered.
reset(); install(dropins=[('reverse-bin.service.d/hostgate.conf', service_dropin_current())])
rc, _ = start_socket(); check('B + service drop-in: socket start', rc == 0 and hg_cgs() == [SOCKCG] and mode_get() == 2, (rc, hg_cgs(), mode_get()))
dropped('before the first Caddy start: denied SNI', 'tls', BADN)
h = hold_http(); check('first Caddy start moved the program to the service cgroup and reset mode 2 to 1', hg_cgs() == [SVCCG] and mode_get() == 1 and link_cg() == ino(cg(SVC)), (hg_cgs(), mode_get(), link_cg()))
answered('Caddy up: denied SNI', 'tls', BADN, warm=True); h.close(); exit_idle('B + drop-in')
answered('after idle exit: denied SNI wakes Caddy', 'tls', BADN); exit_idle('B + drop-in again')

# intent: no allowlist published yet (first boot): hostgate-attach leaves enforce 0 and nothing drops until rb-allowlist loads a list.
reset(); install(hosts=None); rc, _ = start_socket()
check('no list: enforce 0 after socket start', rc == 0 and enforce() == 0, enforce())
answered('no list: denied SNI wakes Caddy', 'tls', BADN); exit_idle('no list')
wr(HOSTS, OKN + '\n'); out = sh('hostgate-load-list %s %s 2>&1' % (PIN, HOSTS)); check('hostgate-load-list turns enforcement on', enforce() == 1, out)
dropped('list loaded: denied SNI', 'tls', BADN)

# intent: the pinned link of a gone cgroup cannot be updated in place (bpf_link_update: "Link has been severed"): that is why the unit removes the link
# pin first. Without that line the second start fails (loudly, no listeners) instead of leaving the new cgroup unfiltered.
reset(); install(socket=socket_text().replace('ExecStartPre=+/bin/rm -f /sys/fs/bpf/hostgate/link\n', ''))
rc, _ = start_socket(); sc('stop', SOCK); rc2, _ = start_socket()
check('stale link pin without rm -f: first start ok, restart fails, nothing listens', rc == 0 and rc2 != 0 and listener_cg(443) == 'none', (rc, rc2, listener_cg(443)))

# intent: a failing attach must not leave unfiltered listeners: ExecStartPre= fails, the socket unit fails, no listener exists.
reset(); install(socket=socket_text().replace('hostgate-attach -o /usr/local/lib/hostgate/hostgate.bpf.o', 'hostgate-attach -o /nonexistent.o'))
rc, _ = start_socket(); check('attach failure: socket unit failed, nothing listens', rc != 0 and show(SOCK, 'ActiveState')['ActiveState'] == 'failed' and listener_cg(443) == 'none' and listener_cg(80) == 'none', (rc, show(SOCK, 'ActiveState'), listener_cg(443)))

# intent: rb-allowlist and hostgate-log have Wants=reverse-bin.service, which starts Caddy at boot. An empty Wants= in a drop-in does not reset
# it (systemd 257), so the socket-activation directory has full copies; they must differ from the stock units in the dependency lines only.
wr('/usr/local/lib/hostgate/rb-allowlist', '#!/bin/sh\nexec sleep 30\n'); os.chmod('/usr/local/lib/hostgate/rb-allowlist', 0o755)
for lab, d in (('stock units', '/deploy'), ('socket-activation units', DEP)):
    reset(); install()
    for u in ('rb-allowlist.service', 'hostgate-log.service'): sh('cp %s/%s %s/%s' % (d, u, SD, u))
    sc('daemon-reload'); sc('start', 'rb-allowlist.service', 'hostgate-log.service')
    check('%s: starting rb-allowlist and hostgate-log %s Caddy' % (lab, 'starts' if d == '/deploy' else 'does not start'), starts() == (1 if d == '/deploy' else 0), starts())
    sc('stop', 'rb-allowlist.service', 'hostgate-log.service', SOCK, SVC)
    for u in ('rb-allowlist.service', 'hostgate-log.service'): os.unlink(SD + '/' + u)
for u in ('rb-allowlist.service', 'hostgate-log.service'):
    body = lambda p: {l for l in rd(p).splitlines() if l and not l.startswith('#') and 'reverse-bin.' not in l}
    check(u + ': copy differs from the stock unit in reverse-bin.* dependency lines only', body('/deploy/' + u) == body(DEP + '/' + u), body('/deploy/' + u) ^ body(DEP + '/' + u))

reset(); summary()
