"""Mode 4 (hold): an undecided first segment is stored and DROPPED at the listener, so no child exists until the name is judged; the follow-up
segment decides. Denied: the server never accepts and the retransmits keep being dropped. Allowed: the deciding segment passes, the client
retransmits the held bytes. Every fail-open path (Nagle client, lost/reordered segment, full tables, over the limits, SYN cookies) falls back to mode 2.
Real sockets (IPv4 and IPv6, real retransmits) where the kernel splits one write; raw injection (rawflow.Flow, IPv4) where the segment order is the case.
tcp_timestamps is off (injected segments carry no options): the MSS is 1452 (IPv4) / 1432 (IPv6) on lo with MTU 1492."""
from kt import *
from rawflow import *
log('kernel', os.uname().release)
FIX = '/tests/fixtures/'
ALLOWED = b'allowed0001.example.test'; DENIED = b'denied00001.example.test'
LATE = bytes.fromhex(open(FIX + 'chrome159-tls-late.hex').read().strip())   # real Chrome 159 PQ hello, name at byte 1800: always in segment 2
LONG = open(FIX + 'chrome159-http-longurl.bin', 'rb').read()                # 5422-byte request, Host beyond the 4096-byte window
check('fixtures: late hello 1838 bytes, name at 1800; long request 5422 bytes', len(LATE) == 1838 and LATE.find(ALLOWED) == 1800 and len(LONG) == 5422)
def nm(k): return ALLOWED if k == 'A' else DENIED
def sw(full, k): return full.replace(ALLOWED, nm(k))
def req(host, pad):
    """an HTTP request whose Host comes after `pad` bytes of User-Agent: one write, the kernel splits it (pad 1500: 2 segments, 3000: 3)"""
    return b'GET / HTTP/1.1\r\nUser-Agent: ' + b'x' * pad + b'\r\nHost: ' + host + b'\r\n\r\n'
def served(host): return b'ok %s 0 %s' % (host, hashlib.sha1(b'').hexdigest().encode())

srv = start_server()
sysctl_w('net.ipv4.tcp_timestamps', 0)
sysctl_w('net.ipv4.ip_local_port_range', '50000 60999')   # fixed client ports below stay outside the ephemeral range
sh('ip link set lo mtu 1492'); lo_gso(0)
log(load_prog(0)); write_names([ALLOWED.decode()]); rc, out = load_list(); check('setup', rc == 0 and enforce() == 1, out)
tc = Map.get('tcfg')
def mode(m): tc.idx_update(0, m)
tc.idx_update(1, 0x5df08100 | 1 << 29)   # the default `trunc` mask plus f:drop_flow
lg = start_log()
mode(4)

# ---------- raw map access (struct fkey keys) ----------
def rawmap(name):
    fd, e = obj_get('%s/%s' % (PIN, name)); return fd if fd >= 0 else None
def fkey(ip, sport, dport, fam=4):
    return (socket.inet_pton(socket.AF_INET6, ip) if fam == 6 else socket.inet_aton(ip).ljust(16, b'\0')) + struct.pack('!HH', sport, dport)
def mop(cmd, fd, key, val=None, vsz=24, flags=0):
    kb = ctypes.create_string_buffer(key, len(key)); vb = ctypes.create_string_buffer(val if val is not None else bytes(vsz), vsz)
    r, e, _ = bpf(cmd, struct.pack('<IxxxxQ', fd, ctypes.addressof(kb)) if cmd == 3 else struct.pack('<IxxxxQQQ', fd, ctypes.addressof(kb), ctypes.addressof(vb), flags))
    return (r, e, vb.raw)
def mkeys(fd):
    out = []; cur = None
    while True:
        nb = ctypes.create_string_buffer(20); kp = 0
        if cur is not None: kb = ctypes.create_string_buffer(cur, 20); kp = ctypes.addressof(kb)
        r, e, _ = bpf(4, struct.pack('<IxxxxQQ', fd, kp, ctypes.addressof(nb)))
        if r != 0: return out
        cur = nb.raw; out.append(cur)
held = rawmap('held'); pendfd = rawmap('pend')
check('the held map is pinned', held is not None)

# ---------- counters, netstat, TCP_INFO ----------
NOISE = ('pass_other', 'pass_syn', 'drop_empty')   # handshake ACKs, SYNs, pass-through of everything that is not a first segment
ANY = None
def ctr(s0):
    d = sdelta(s0, stats())
    for k in NOISE: d.pop(k, 0)
    return d
def match(d, want):
    """want: exact counts; ANY = whatever; counters not named must not move"""
    return all(d.get(k, 0) == v for k, v in want.items() if v is not ANY) and all(k in want for k in d)
def wait_stat(s0, name, n, timeout=4.0):
    """wait (bounded) until counter `name` has moved by n: the event a negative case waits for before it asserts that nothing came"""
    end = time.time() + timeout
    while sdelta(s0, stats()).get(name, 0) < n and time.time() < end: time.sleep(0.01)
def netstat():
    L = open('/proc/net/netstat').read().split('\n')
    for i in range(len(L) - 1):
        if L[i].startswith('TcpExt:') and L[i + 1].startswith('TcpExt:') and i % 2 == 0: return dict(zip(L[i].split()[1:], map(int, L[i + 1].split()[1:])))
def tcp_info(s):
    b = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 192)
    return {'retransmits': b[2], 'backoff': b[4], 'total_retrans': struct.unpack_from('<I', b, 100)[0]}
def recv(s, t, until=lambda b: len(b) > 0):
    """read until `until` holds or t seconds pass; b'RST' if the peer reset"""
    got = b''; end = time.time() + t
    while not until(got) and time.time() < end:
        s.settimeout(max(0.01, end - time.time()))
        try: r = s.recv(65536)
        except socket.timeout: break
        except ConnectionResetError: return got + b'RST'
        if not r: break
        got += r
    return got

def real(tag, port, fam, data, k, want, acc_n, serve, wait=None, nodelay=True, rto_free=False, sport=0):
    """real TCP client, one write `data`; serve: True = the reply must arrive (TLS: a ServerHello record, HTTP: the 200 echo), False = nothing;
    wait = (counter, n): the event after which absence is asserted. rto_free: no RTO fired anywhere (TcpExt TCPTimeouts, TCP_INFO backoff)."""
    s0 = stats(); n0 = netstat(); a0 = acc(port); t0 = time.perf_counter()
    s = socket.socket(socket.AF_INET if fam == 4 else socket.AF_INET6, socket.SOCK_STREAM)
    if nodelay: s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if sport: s.bind((addr(fam), sport))
    s.settimeout(3); s.connect((addr(fam), port)); sp = s.getsockname()[1]
    for w in (data if isinstance(data, list) else [data]): s.sendall(w)
    if serve:
        got = recv(s, 3.0, (lambda b: b.startswith(b'\x16\x03\x03')) if port == 443 else (lambda b: b.endswith(served(nm(k)))))
        dt = time.perf_counter() - t0
        good = got.startswith(b'\x16\x03\x03') if port == 443 else (got.startswith(b'HTTP/1.1 200') and got.endswith(served(nm(k))))
    else:
        if wait: wait_stat(s0, *wait)
        got = recv(s, 0.3); good = got == b''; dt = 0
    ti = tcp_info(s); n1 = netstat(); d = ctr(s0); a = acc(port) - a0
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()   # RST: a denied client must not keep retransmitting into the next case's counters
    ok = match(d, want) and (acc_n is ANY or a == acc_n) and good
    if rto_free:
        dn = {x: n1[x] - n0[x] for x in n1 if n1[x] != n0[x] and x in ('TCPTimeouts', 'TCPLossProbes', 'TCPFastRetrans', 'TCPLostRetransmit', 'TCPSackRecovery', 'TCPRackRecovery')}
        ok = ok and dn.get('TCPTimeouts', 0) == 0 and ti['backoff'] == 0
        log('  %s: %.1f ms to the reply, TCP_INFO %s, netstat %s' % (tag, dt * 1e3, ti, dn))
    check(tag, ok, '%s acc=%d got=%r | want %s acc=%d serve=%s' % (fmt_d(d), a, got[:12], fmt_d({k: v for k, v in want.items() if v is not ANY}), acc_n, serve) if not ok else '%s acc=%d' % (fmt_d(d), a))
    return sp, s

# ================= a. denied split: the server never accepts, retransmits keep being dropped =================
# intent: a denied split name leaves no socket behind: no accept, no bytes, drop_hold for segment 1, drop_name for the deciding segment, drop_flow for every retransmit
for fam in (4, 6):
    sp, _ = real('a: denied split TLS (late hello), IPv%d, past two RTO retransmits' % fam, 443, fam, sw(LATE, 'D'), 'D', {'drop_hold': 1, 'drop_name': 1, 'drop_flow': ANY}, 0, False, wait=('drop_flow', 2))
    real('a: denied split HTTP (2 segments), IPv%d' % fam, 80, fam, req(DENIED, 1500), 'D', {'drop_hold': 1, 'drop_name': 1, 'drop_flow': ANY}, 0, False, wait=('drop_flow', 2))
    if fam == 4: sp4 = sp
# intent: the held first segment still logs its stage-0 pass_trunc event (same mask bit as today), the deciding segment a stage-1 drop_name with the reassembled hello
e = wait_event(lambda x: x['sport'] == sp4 and x['stage'] == 1 and x['verdict'] == 'drop_name') or []
ev = [(x['stage'], x['verdict'], x['segs'], x['len']) for x in e if x['sport'] == sp4][:2]
check('a: events of the denied flow: stage-0 pass_trunc (1 segment), stage-1 drop_name (2 segments, 1838 bytes)', ev == [(0, 'pass_trunc', 1, 1452), (1, 'drop_name', 2, 1838)], ev)

# ================= b. allowed split: served, no RTO =================
# intent: the deciding segment passes and the client retransmits the held bytes by loss detection (SACK), not by a retransmission timeout
for fam in (4, 6):
    real('b: allowed split TLS (late hello), IPv%d' % fam, 443, fam, sw(LATE, 'A'), 'A', {'drop_hold': 1, 'pass_ok2': 1}, 1, True, rto_free=True)
    real('b: allowed split HTTP (2 segments), IPv%d' % fam, 80, fam, req(ALLOWED, 1500), 'A', {'drop_hold': 1, 'pass_ok2': 1}, 1, True, rto_free=True)

# ================= c. three segments, name in the third =================
# intent: an undecided second segment is held too (drop_hold 2); the third decides
real('c: 3 segments, name in the 3rd, allowed', 80, 4, req(ALLOWED, 3000), 'A', {'drop_hold': 2, 'pass_ok2': 1}, 1, True, rto_free=True)
real('c: 3 segments, name in the 3rd, denied', 80, 4, req(DENIED, 3000), 'D', {'drop_hold': 2, 'drop_name': 1, 'drop_flow': ANY}, 0, False, wait=('drop_flow', 1))

# ================= d. fail open: a client that has sent segment 1 and sends nothing more until it is ACKed =================
# intent: Nagle client (2nd small write waits for the ACK of the 1st): not hung. The kernel folds the waiting write into the RTO retransmit, which then carries the name
# and is judged at the listener (so a denied one is never accepted); acc is not asserted, it depends on that kernel detail
HTTP1 = b'GET / HTTP/1.1\r\n'
real('d: Nagle client, allowed: served', 80, 4, [HTTP1, b'Host: ' + ALLOWED + b'\r\n\r\n'], 'A', {'drop_hold': 1, 'pass_ok2': 1}, ANY, True, nodelay=False)
real('d: Nagle client, denied: no reply', 80, 4, [HTTP1, b'Host: ' + DENIED + b'\r\n\r\n'], 'D', {'drop_hold': 1, 'drop_name': 1, 'drop_flow': ANY}, ANY, False, nodelay=False, wait=('drop_name', 1))
# intent: the client's rest only comes after the first RTO retransmit (pass_other = it passed): that retransmit carries nothing new, it is let through, the child judges the rest as mode 2
def late(tag, k):
    s0 = stats(); a0 = acc(80); s = csock(80, timeout=3); s.sendall(HTTP1); wait_stat(s0, 'pass_other', 1); s.sendall(b'Host: ' + nm(k) + b'\r\n\r\n')
    if k == 'A': got = recv(s, 3.0, lambda b: b.endswith(served(ALLOWED)))
    else: wait_stat(s0, 'drop_name', 1); got = recv(s, 0.3)
    d = ctr(s0); a = acc(80) - a0; s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()
    want = {'drop_hold': 1, 'pass_ok2': 1} if k == 'A' else {'drop_hold': 1, 'drop_name': 1, 'drop_flow': ANY}
    check('%s [%s]' % (tag, k), match(d, want) and a == 1 and (got.endswith(served(ALLOWED)) if k == 'A' else got == b''), (fmt_d(d), a, got[:12]))
late('d: 2nd write only after the retransmit of segment 1 passed: accepted, judged on the child', 'A'); late('d: 2nd write only after the retransmit of segment 1 passed: accepted, judged on the child', 'D')

# ================= raw injection cases (IPv4) =================
pendm = Map.get('pend')
def inject_case(tag, k, plan, want, acc_n, n_deliver, port=443, full=None, wait=1.2, mid=None, rawmode=None):
    """plan: (a, b) = inject full[a:b] at stream offset a; mid[i] = callable run before step i. n_deliver: bytes the server app got (raw mode, sha checked),
    None = no reply. The denied variants run the TLS server (a ServerHello would show if the hello got through), the allowed ones the raw one (exact bytes)."""
    full = sw(full if full is not None else LATE, k)
    raw = (k == 'A') if rawmode is None else rawmode
    if port == 443:
        if raw: open('/run/hostgate/raw443', 'w').close()
        elif os.path.exists('/run/hostgate/raw443'): os.unlink('/run/hostgate/raw443')
    s0 = stats(); f = Flow(port)
    for i, step in enumerate(plan):
        if mid and i in mid: mid[i](f)
        f.inject(step[0], full[step[0]:step[1]])
    rep = f.wait_reply(wait); d = ctr(s0); a = acc(port) - f.a0; f.close()
    if port == 443 and raw:
        n = None
        if rep.startswith(b'RAW '):
            _, n, h = rep.split(); n = int(n); n = n if h == hashlib.sha1(full[:n]).hexdigest().encode() else -1
        good = n == n_deliver
    elif port == 443: good = (n_deliver is None) == (rep == b'')
    else: good = (n_deliver is None and rep == b'') or (n_deliver is not None and rep.startswith(b'HTTP/1.1 200'))
    ok = match(d, want) and a == acc_n and good
    check('%s [%s]' % (tag, k), ok, '%s acc=%d rep=%r | want %s acc=%d deliver=%s' % (fmt_d(d), a, rep[:12], fmt_d({x: v for x, v in want.items() if v is not ANY}), acc_n, n_deliver) if not ok else '%s acc=%d' % (fmt_d(d), a))
C = 1452; N = len(LATE)
FL = {'drop_flow': ANY}
# ---- e. segment 2 lost, then segment 1 retransmitted, then segment 2 ----
# intent: the retransmit of an undecided segment 1 is let through (fail open); the child then judges segment 2 as in mode 2
inject_case('e: seg1, seg1 again (seg 2 lost), seg2', 'A', [(0, C), (0, C), (C, N)], {'drop_hold': 1, 'pass_ok2': 1}, 1, N)
inject_case('e: seg1, seg1 again (seg 2 lost), seg2', 'D', [(0, C), (0, C), (C, N)], {'drop_hold': 1, 'drop_name': 1}, 1, None)
# ---- f. segment 2 before segment 1 ----
# intent: segment 2 alone is judged as a first segment (not TLS: dropped, no state); segment 1 is then held and the resent segment 2 decides;
# allowed: segment 1 then reaches the child by the client's retransmit (the injected tail)
inject_case('f: seg2, seg1, seg2, (seg1)', 'A', [(C, N), (0, C), (C, N), (0, C)], {'drop_notls': 1, 'drop_hold': 1, 'pass_ok2': 1}, 1, N)
inject_case('f: seg2, seg1, seg2, (seg1)', 'D', [(C, N), (0, C), (C, N), (0, C)], {'drop_notls': 1, 'drop_hold': 1, 'drop_name': 1, 'drop_flow': 1}, 0, None)
# ---- g. hole: 1, 3, 2 ----
# intent: segment 3 ahead of the held bytes is dropped (drop_ooo), segment 2 joins (still no name: held), the resent segment 3 decides;
# allowed: the client then retransmits 1 and 2 to the child (the injected tail of the plan); denied: those hit the dropped flow
inject_case('g: seg1, seg3, seg2, seg3, (seg1, seg2)', 'A', [(0, 1000), (1500, N), (1000, 1500), (1500, N), (0, 1000), (1000, 1500)], {'drop_hold': 2, 'drop_ooo': 1, 'pass_ok2': 1}, 1, N)
inject_case('g: seg1, seg3, seg2, seg3, (seg1, seg2)', 'D', [(0, 1000), (1500, N), (1000, 1500), (1500, N), (0, 1000), (1000, 1500)], {'drop_hold': 2, 'drop_ooo': 1, 'drop_name': 1, 'drop_flow': 2}, 0, None)
# ---- i. pend entry evicted while the flow is held ----
def evict(f):
    r, e, _ = mop(3, pendfd, fkey('127.0.0.1', f.sport, 443), vsz=1)
    check('i: the pend entry of the held flow existed and is deleted', r == 0, e)
# intent: no bytes to join: the flow passes unjudged (pass_trunc, like today's eviction) and nothing hangs; the client retransmit completes the stream
for k in 'AD':
    inject_case('i: pend evicted while held: seg1, (evict), seg2, seg1', k, [(0, C), (C, N), (0, C)], {'drop_hold': 1, 'pass_trunc': 1}, 1, N, mid={1: evict})
# ---- j. over the limits ----
# intent: 4 segments without a verdict reach MAXSEG: the 4th passes unjudged (pass_trunc), the client then retransmits 1-3, served for both names as in mode 2
for k in 'AD':
    inject_case('j: 5 small segments, name in the 5th (limit at the 4th)', k, [(0, 400), (400, 800), (800, 1200), (1200, 1600), (1600, N), (0, 400), (400, 800), (800, 1200)], {'drop_hold': 3, 'pass_trunc': 1}, 1, N)
# intent: the 5422-byte request, Host beyond the 4096-byte window: the 3rd segment fills the window, passes unjudged; served as in mode 2
for k in 'AD':
    inject_case('j: 5422-byte request, Host at byte 5019', k, [(0, C), (C, 2 * C), (2 * C, 3 * C), (3 * C, 5422), (0, C), (C, 2 * C)], {'drop_hold': 2, 'pass_trunc': 1}, 1, 1, port=80, full=LONG, wait=1.0)

# ================= h. held table full =================
# intent: a flood that fills `held` degrades to mode 2 (the first segment passes, the child judges), never evicts a held flow and never hangs a client
if held is not None:
    dummy = []; i = 0
    while True:
        key = fkey('10.%d.%d.%d' % (99, i >> 8, i & 255), 1000, 443); r, e, _ = mop(2, held, key, struct.pack('<QQII', 0, 0, 0, 2), flags=1)
        if r: break
        dummy.append(key); i += 1
    check('h: held filled to its 4096 entries (E2BIG)', e == 7 and len(mkeys(held)) == 4096, (e, len(mkeys(held))))
    real('h: held full, allowed split: served as mode 2', 443, 4, sw(LATE, 'A'), 'A', {'pass_trunc': 1, 'pass_ok2': 1}, 1, True)
    real('h: held full, denied split: accepted, judged on the child, no reply', 443, 4, sw(LATE, 'D'), 'D', {'pass_trunc': 1, 'drop_name': 1, 'drop_flow': ANY}, 1, False, wait=('drop_name', 1))
    for key in dummy: mop(3, held, key, vsz=1)
    check('h: dummy entries removed', len(mkeys(held)) < 4096)

# ================= k. SYN cookies: no request sock =================
# intent: without a request sock a passed segment 2 would fail the cookie check and the listener would RST: hold only with a request sock, else mode 2
sysctl_w('net.ipv4.tcp_syncookies', 2)
real('k: syncookies forced, allowed split: served, no RST', 443, 4, sw(LATE, 'A'), 'A', {'pass_trunc': 1, 'pass_ok2': 1}, 1, True)
real('k: syncookies forced, denied split: accepted, no reply', 443, 4, sw(LATE, 'D'), 'D', {'pass_trunc': 1, 'drop_name': 1, 'drop_flow': ANY}, 1, False, wait=('drop_name', 1))
sysctl_w('net.ipv4.tcp_syncookies', 1)

# ================= l. an older connection's entry on the same 4-tuple =================
# intent: a DENY entry of an earlier connection (same client port) must not drop a new allowed connection: the new ISN is far from the entry's base
P = 41001
key = fkey('127.0.0.1', P, 443)
real('l: denied split from a fixed port (leaves a DENY entry)', 443, 4, sw(LATE, 'D'), 'D', {'drop_hold': 1, 'drop_name': 1, 'drop_flow': ANY}, 0, False, sport=P, wait=('drop_flow', 1))
base1 = struct.unpack_from('<I', mop(1, held, key)[2], 16)[0] if held is not None else None
check('l: the held entry of the first connection exists', held is not None and mop(1, held, key)[0] == 0)
real('l: allowed split from the same port: served', 443, 4, sw(LATE, 'A'), 'A', {'drop_hold': 1, 'pass_ok2': 1}, 1, True, sport=P)
check('l: the entry was replaced (new base), not reused', held is not None and struct.unpack_from('<I', mop(1, held, key)[2], 16)[0] != base1)

# ================= m. request sock gone while a denied client keeps retransmitting =================
# intent: the DENY entry, not the request sock, keeps dropping: after the request sock expired (tcp_synack_retries 0: 1 s) the retransmits are still dropped, nothing is accepted
old = open('/proc/sys/net/ipv4/tcp_synack_retries').read().strip(); sysctl_w('net.ipv4.tcp_synack_retries', 0)
real('m: denied split, request sock expired after 1 s, client keeps retransmitting (3 retransmits seen)', 443, 4, sw(LATE, 'D'), 'D', {'drop_hold': 1, 'drop_name': 1, 'drop_flow': ANY}, 0, False, wait=('drop_flow', 3))
# intent: an undecided held flow whose request sock expired: the let-through retransmit finds no request sock, the kernel refuses it, nothing is accepted and no hang
f = Flow(443); s0 = stats(); f.inject(0, LATE[:C]); time.sleep(1.5); f.inject(0, LATE[:C]); f.pump(0.5); d = ctr(s0); a = acc(443) - f.a0; f.close()
check('m: held flow, request sock expired, retransmit: not accepted', a == 0 and match(d, {'drop_hold': 1}), (a, fmt_d(d)))
sysctl_w('net.ipv4.tcp_synack_retries', old)

# ================= n. enforce 0 =================
# intent: mode 4 with enforce 0 holds and drops nothing. (Enforce 0 also passes the bare handshake ACK, so the child exists before the data and the program
# sees no listener segment at all, in every mode: both names are served and no counter moves.)
set_enforce(0)
real('n: enforce 0, allowed split: served, nothing held', 443, 4, sw(LATE, 'A'), 'A', {}, 1, True)
real('n: enforce 0, denied split: served too, nothing held or dropped', 443, 4, sw(LATE, 'D'), 'D', {}, 1, True)
set_enforce(1)

# ================= timer: the held entry disappears =================
# intent: the timer deletes a held entry 70 s after insertion (a request sock lives ~63 s), so the table cannot fill up with finished flows
if held is not None:
    n_now = len(mkeys(held)); t0 = time.time()
    while mkeys(held) and time.time() - t0 < 80: time.sleep(1)
    check('timer: all held entries gone after ~70 s', not mkeys(held) and 55 < time.time() - t0 < 80, (n_now, len(mkeys(held)), round(time.time() - t0)))
lg.terminate(); srv.terminate()
summary()
