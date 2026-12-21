"""Follow-up (split first segment) judging under reorder, duplicates, overlapping retransmits, holes, the segment limit and pauses, with REAL Chrome 159 bytes
(tests/fixtures/chrome159-*: a late-SNI hello, an early-SNI hello, a 419-byte request, a 5422-byte request whose Host sits at byte 5019; the host name was
rewritten to the same-length allowed name, the denied name is the same-length rewrite done here).
How segments reach the wire out of order: connect() for real (the 3-way handshake is real), then put the client socket in TCP_REPAIR so the kernel stack stays
silent (no retransmit, no ACK of its own), read snd_nxt/rcv_nxt with TCP_REPAIR_QUEUE + TCP_QUEUE_SEQ and inject every data segment with an IPPROTO_RAW socket
(IP_HDRINCL, own checksums) on lo. Server answers are read with a raw IPPROTO_TCP socket (the repaired socket drops ACKs ahead of its snd_nxt).
Timestamps are off (injected segments carry no TCP options). Segment cut points are chosen by the plan, so lo MTU is irrelevant.
Server side: port 443 in raw mode (reply 'RAW <bytes delivered to the app> <sha1>') for byte-exact delivery checks, in TLS mode only for the pause case; port 80 echo."""
from kt import *
log('kernel', os.uname().release)
TCP_REPAIR, TCP_REPAIR_QUEUE, TCP_QUEUE_SEQ, RECV_Q, SEND_Q = 19, 20, 21, 1, 2
FIX = '/tests/fixtures/'
ALLOWED = b'allowed0001.example.test'; DENIED = b'denied00001.example.test'
assert len(ALLOWED) == len(DENIED) == 24
def blob(n): return open(FIX + n, 'rb').read()
def hexblob(n): return bytes.fromhex(open(FIX + n).read().strip())
LATE = hexblob('chrome159-tls-late.hex'); EARLY = hexblob('chrome159-tls-early.hex')
PLAIN = blob('chrome159-http-plain.bin'); LONG = blob('chrome159-http-longurl.bin')
check('fixtures: SNI/Host offsets', (LATE.find(ALLOWED), EARLY.find(ALLOWED), PLAIN.find(ALLOWED), LONG.find(ALLOWED)) == (1800, 127, 22, 5025) and len(LATE) == len(EARLY) == 1838, (LATE.find(ALLOWED), EARLY.find(ALLOWED)))
check('fixtures: byte 1452 of the late hello is not a TLS record start (so a leading segment 2 is "not TLS")', LATE[1452] != 0x16 and PLAIN[30:34] != b'GET ')

srv = start_server()
sysctl_w('net.ipv4.tcp_timestamps', 0)
log(load_prog(0)); write_names([ALLOWED.decode()]); rc, out = load_list(); check('setup', rc == 0 and enforce() == 1, out)
tc = Map.get('tcfg')
def mode(m): tc.idx_update(0, m)
tc.idx_update(1, 0x1df00100 | 1 << 29 | 1 << 30)   # hostgate-ctl "trunc" mask plus f:drop_flow and f:pass_ooo: stage-0 pass_trunc, stage 1: name drops, pass_trunc, pass_ok2, drop_ooo, drop_trunc, drop_flow, pass_ooo
FLOWEV = (1, 'drop_flow', 0, 0)   # a drop_flow event: no pending entry, so no bytes (segs 0, len 0); plen = this segment's payload
lg = start_log()

def csum(b):
    if len(b) & 1: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)); s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

class Flow:
    """one real TCP connection to the server whose data segments are injected by hand; offsets are stream offsets of the request."""
    def __init__(self, port):
        self.port = port; self.srvseg = {}; self.ack_rel = 0
        self.rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        self.tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self.a0 = acc(port)
        s = csock(port, timeout=2); self.s = s
        s.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR, 1)
        s.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR_QUEUE, SEND_Q); self.snd = struct.unpack('I', s.getsockopt(socket.IPPROTO_TCP, TCP_QUEUE_SEQ, 4))[0]
        s.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR_QUEUE, RECV_Q); self.rcv = struct.unpack('I', s.getsockopt(socket.IPPROTO_TCP, TCP_QUEUE_SEQ, 4))[0]
        self.sport = s.getsockname()[1]
    def inject(self, off, data=b'', flags=0x18):
        tcp = struct.pack('!HHIIBBHHH', self.sport, self.port, (self.snd + off) & 0xffffffff, self.rcv, 5 << 4, flags, 0xffff, 0, 0) + data
        lo = socket.inet_aton('127.0.0.1')
        c = csum(lo + lo + struct.pack('!BBH', 0, 6, len(tcp)) + tcp); tcp = tcp[:16] + struct.pack('!H', c) + tcp[18:]
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), random.randrange(1, 65535), 0x4000, 64, 6, 0, lo, lo)
        ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
        self.tx.sendto(ip + tcp, ('127.0.0.1', 0))
    def pump(self, timeout=0.0):
        end = time.time() + timeout
        while True:
            r, _, _ = select.select([self.rx], [], [], max(0, end - time.time()))
            if not r: return
            p = self.rx.recv(65535); ihl = (p[0] & 15) * 4
            sp, dp, seq, ack, off, fl = struct.unpack('!HHIIBB', p[ihl:ihl + 14])
            if sp == self.port and dp == self.sport:
                d = p[ihl + (off >> 4) * 4:]
                if d: self.srvseg[seq] = d
                if fl & 0x10: self.ack_rel = max(self.ack_rel, (ack - self.snd) & 0xffffffff)
    def reply(self):
        out = b''; cur = self.rcv
        while cur in self.srvseg: out += self.srvseg[cur]; cur = (cur + len(self.srvseg[cur])) & 0xffffffff
        return out
    def wait_reply(self, timeout):
        end = time.time() + timeout
        while not self.reply() and time.time() < end: self.pump(max(0.0, min(0.05, end - time.time())))
        self.pump(0.0)
        return self.reply()
    def close(self):
        self.inject(self.ack_rel, flags=0x14)   # RST at the server's rcv_nxt: tears down whatever is left of the server socket (data-less segments pass)
        self.s.close(); self.rx.close(); self.tx.close()

def stat_clean(d):
    for k in ('pass_other', 'pass_syn', 'drop_empty'): d.pop(k, 0)
    return d

pendm = Map.get('pend')
def pend_n():
    """number of entries in the pending-reassembly LRU map."""
    n = 0; cur = None
    while True:
        nb = ctypes.create_string_buffer(128); kp = 0
        if cur is not None: kb = ctypes.create_string_buffer(cur, 128); kp = ctypes.addressof(kb)
        r, e, _ = bpf(4, struct.pack('<IxxxxQQ', pendm.fd, kp, ctypes.addressof(nb)))
        if r != 0: return n
        n += 1; cur = nb.raw

RECORDS = []
def run(tag, port, full, plan, m, kind, want, wait=1.2, rawmode=True, pend=None):
    """plan: list of (a, b) = inject full[a:b] at stream offset a, or a float = sleep that many seconds (the pause IS the case).
    want = (counters, accepted, n_delivered_or_None, events); returns nothing, records a check."""
    ctr, wacc, wn, wevs = want
    if port == 443:
        if rawmode: open('/run/hostgate/raw443', 'w').close()
        elif os.path.exists('/run/hostgate/raw443'): os.unlink('/run/hostgate/raw443')
    s0 = stats(); p0 = pend_n(); f = Flow(port)
    for step in plan:
        if isinstance(step, float): time.sleep(step); continue
        f.inject(step[0], full[step[0]:step[1]])
    rep = f.wait_reply(wait)
    sd = stat_clean(sdelta(s0, stats())); a = acc(port) - f.a0; dp = pend_n() - p0; f.close()
    if port == 443 and rawmode:
        if rep.startswith(b'RAW '):
            _, n, h = rep.split(); n = int(n); got = ('n=%d' % n, n if h == hashlib.sha1(full[:n]).hexdigest().encode() else -1)
        else: got = ('none', None)
        okr = (wn is None and rep == b'') or (wn is not None and got[1] == wn)
        obs = got[0] if got[1] != -1 else 'n=%d BAD-SHA' % n
    elif port == 443:
        okr = (wn is None) == (rep == b''); obs = ('reply %s' % rep[:6].hex()) if rep else 'no reply'
    else:
        exp = b'ok %s 0 %s' % (kind_name(kind), hashlib.sha1(b'').hexdigest().encode())
        okr = (wn is None and rep == b'') or (wn is not None and rep.startswith(b'HTTP/1.1 200') and rep.endswith(exp)); obs = ('served host=%s' % rep.rsplit(b' ', 3)[-3].decode()) if rep else 'no reply'
    ok = sd == ctr and a == wacc and okr and (pend is None or dp == pend)
    if pend is not None: obs += ' pend%+d' % dp
    RECORDS.append((tag, m, kind, f.sport, wevs, full))
    check('%s [mode %d %s]' % (tag, m, kind), ok, '%s acc=%d %s | want %s acc=%d %s' % (fmt_d(sd), a, obs, fmt_d(ctr), wacc, 'reply' if wn else 'none') if not ok else '%s acc=%d %s' % (fmt_d(sd), a, obs))
def kind_name(k): return ALLOWED if k == 'A' else DENIED
def sw(full, k): return full.replace(ALLOWED, kind_name(k))

def judged(tag, port, full, plan, pre, ev0, segs, ln, n_full, n_before, extra_d2=None, modes=(1, 2), **kw):
    """case where the name is decided by one follow-up segment: A -> pass_ok2, D -> drop_name (dropped from mode 2 on, so only n_before bytes reach the server)."""
    for m in modes:
        for k in 'AD':
            mode(m); h = sw(full, k)
            c = dict(pre); v = 'pass_ok2' if k == 'A' else 'drop_name'; c[v] = c.get(v, 0) + 1
            if k == 'D' and m >= 2 and extra_d2: c.update(extra_d2)
            drop = k == 'D' and m >= 2
            run(tag, port, h, plan, m, k, (c, 1, n_before if drop else n_full, ev0 + [(1, v, segs, ln)] + [FLOWEV] * c.get('drop_flow', 0)), **kw)

H = LATE
# ---- control: in order, 2 segments ----
judged('control: in order seg1, seg2', 443, H, [(0, 1452), (1452, 1838)], {'pass_trunc': 1}, [(0, 'pass_trunc', 1, 1452)], 2, 1838, 1838, 1452)
# ---- intent: seg2 reaches the listener before seg1: judged there as a first segment (not TLS: dropped), then seg1, then the client's retransmit of seg2 ----
judged('seg2 before seg1, then seg2 again', 443, H, [(1452, 1838), (0, 1452), (1452, 1838)], {'drop_notls': 1, 'pass_trunc': 1}, [(0, 'pass_trunc', 1, 1452)], 2, 1838, 1838, 1452)
# ---- intent: duplicate segment 1; duplicate middle segment; duplicate of the deciding segment (after the verdict: passes for A/mode 1, drop_flow for a denied flow in mode 2) ----
judged('seg1, seg1 dup, seg2', 443, H, [(0, 1452), (0, 1452), (1452, 1838)], {'pass_trunc': 1}, [(0, 'pass_trunc', 1, 1452)], 2, 1838, 1838, 1452)
judged('seg1, seg2, seg2 dup, seg3', 443, H, [(0, 1000), (1000, 1500), (1000, 1500), (1500, 1838)], {'pass_trunc': 2}, [(0, 'pass_trunc', 1, 1000)], 3, 1838, 1838, 1500)
judged('seg1, seg2 (decides), seg2 dup', 443, H, [(0, 1452), (1452, 1838), (1452, 1838)], {'pass_trunc': 1}, [(0, 'pass_trunc', 1, 1452)], 2, 1838, 1838, 1452, extra_d2={'drop_flow': 1})
# ---- intent: overlapping retransmits (a re-segmented resend that starts inside the bytes already seen): the seen bytes are skipped, the joined bytes stay exact ----
judged('overlap: seg2 resent from 900 (overlaps seg1 tail by 100)', 443, H, [(0, 1000), (900, 1838)], {'pass_trunc': 1}, [(0, 'pass_trunc', 1, 1000)], 2, 1838, 1838, 1000)
judged('overlap: seg3 resent from 1400 (overlaps seg2 tail by 100)', 443, H, [(0, 1000), (1000, 1500), (1400, 1838)], {'pass_trunc': 2}, [(0, 'pass_trunc', 1, 1000)], 3, 1838, 1838, 1500)
# ---- intent: hole (segment 3 before 2). Mode 2 drops the out-of-order segment (drop_ooo, logged) and judges the in-order resend. Mode 1 logs the same drop_ooo as a
# would-drop and keeps judging; but the kernel has queued the passed bytes 1500-1838 and they never pass the hook again, so once the fill reaches them without a name the flow
# is unjudged: pass_ooo (here the name is at 1800, inside those bytes) ----
for m in (1, 2):
    for k in 'AD':
        mode(m); h = sw(H, k); plan = [(0, 1000), (1500, 1838), (1000, 1500), (1500, 1838)]; v = 'pass_ok2' if k == 'A' else 'drop_name'
        if m == 1: run('hole then fill', 443, h, plan, m, k, ({'pass_trunc': 1, 'drop_ooo': 1, 'pass_ooo': 1}, 1, 1838, [(0, 'pass_trunc', 1, 1000), (1, 'drop_ooo', 1, 1000), (1, 'pass_ooo', 2, 1500)]), pend=0)
        else: run('hole then fill', 443, h, plan, m, k, ({'pass_trunc': 2, 'drop_ooo': 1, v: 1}, 1, 1838 if k == 'A' else 1500, [(0, 'pass_trunc', 1, 1000), (1, 'drop_ooo', 1, 1000), (1, v, 3, 1838)]), pend=0)
# ---- intent: hole after the name: the fill decides. Shadow must judge exactly what mode 2 judges (same verdict, same segs/len), not give up on the flow ----
for m in (1, 2):
    for k in 'AD':
        mode(m); h = sw(H, k); plan = [(0, 1000), (1830, 1838), (1000, 1830), (1830, 1838)]; v = 'pass_ok2' if k == 'A' else 'drop_name'
        drop = m == 2 and k == 'D'
        c = {'pass_trunc': 1, 'drop_ooo': 1, v: 1}
        if drop: c['drop_flow'] = 1
        run('hole after the name, fill decides', 443, h, plan, m, k, (c, 1, 1000 if drop else 1838, [(0, 'pass_trunc', 1, 1000), (1, 'drop_ooo', 1, 1000), (1, v, 2, 1830)] + [FLOWEV] * drop), pend=0)
# ---- intent: segment limit (4 segments / 4096 bytes). 4 segments with the name in the 4th is judged; 5 segments, name in the 5th, hits the limit on the 4th ----
judged('4 segments, name in the 4th: judged', 443, H, [(0, 500), (500, 1000), (1000, 1500), (1500, 1838)], {'pass_trunc': 3}, [(0, 'pass_trunc', 1, 500)], 4, 1838, 1838, 1500, modes=(1, 2, 3))
for m in (1, 2, 3):
    for k in 'AD':
        mode(m); plan = [(0, 400), (400, 800), (800, 1200), (1200, 1600), (1600, 1838)]
        if m < 3: want = ({'pass_trunc': 4}, 1, 1838, [(0, 'pass_trunc', 1, 400), (1, 'pass_trunc', 4, 1600)])
        else: want = ({'pass_trunc': 3, 'drop_trunc': 1, 'drop_flow': 1}, 1, 1200, [(0, 'pass_trunc', 1, 400), (1, 'drop_trunc', 4, 1600), FLOWEV])
        run('5 segments, name in the 5th (limit at the 4th)', 443, sw(H, k), plan, m, k, want)
# ---- control: early SNI: the first segment decides on the listener whatever follows ----
for m in (1, 2):
    for k in 'AD':
        mode(m); plan = [(1452, 1838), (0, 1452), (1452, 1838)]
        want = ({'drop_notls': 1, 'pass_ok': 1}, 1, 1838, []) if k == 'A' else ({'drop_notls': 2, 'drop_name': 1}, 0, None, [])
        run('early-SNI hello, seg2 before seg1, seg2 again', 443, sw(EARLY, k), plan, m, k, want)
# ---- intent: pause of 5 s between segments (no timer anywhere: pending state survives), real TLS server: ServerHello only if the hello got through ----
for m in (1, 2):
    for k in 'AD':
        mode(m); v = 'pass_ok2' if k == 'A' else 'drop_name'; ok = k == 'A' or m == 1
        run('TLS hello, 5 s pause between seg1 and seg2', 443, sw(H, k), [(0, 1452), 5.0, (1452, 1838)], m, k, ({'pass_trunc': 1, v: 1}, 1, 1 if ok else None, [(0, 'pass_trunc', 1, 1452), (1, v, 2, 1838)]), rawmode=False, wait=2.0)
# ---- HTTP: request split inside the Host name, leading second half, pause; and the 5422-byte request with Host beyond 4096 ----
for m in (1, 2):
    for k in 'AD':
        mode(m); v = 'pass_ok2' if k == 'A' else 'drop_name'; ok = k == 'A' or m == 1
        run('HTTP request split inside the Host name, 5 s pause', 80, sw(PLAIN, k), [(0, 30), 5.0, (30, 419)], m, k, ({'pass_trunc': 1, v: 1}, 1, 1 if ok else None, [(0, 'pass_trunc', 1, 30), (1, v, 2, 419)]), wait=1.0)
        run('HTTP request split inside the Host name, 2nd half first', 80, sw(PLAIN, k), [(30, 419), (0, 30), (30, 419)], m, k, ({'drop_nothttp': 1, 'pass_trunc': 1, v: 1}, 1, 1 if ok else None, [(0, 'pass_trunc', 1, 30), (1, v, 2, 419)]), wait=1.0)
for m in (1, 2, 3):
    for k in 'AD':
        mode(m); plan = [(0, 1452), (1452, 2904), (2904, 4356), (4356, 5422)]
        if m < 3: want = ({'pass_trunc': 3}, 1, 1, [(0, 'pass_trunc', 1, 1452), (1, 'pass_trunc', 3, 4096)])
        else: want = ({'pass_trunc': 2, 'drop_trunc': 1, 'drop_flow': 1}, 1, None, [(0, 'pass_trunc', 1, 1452), (1, 'drop_trunc', 3, 4096), FLOWEV])
        run('5422-byte request, Host at 5019 (beyond the 4096 window)', 80, sw(LONG, k), plan, m, k, want, wait=1.0)

# ---- intent: the whole 5422-byte request arrives as ONE skb (GRO-merged on a real NIC; here one 5422-byte segment): window already full at the listener, so there is
# no follow-up segment and no verdict would ever come. The limit must apply at once (mode 3: drop_trunc, else pass) and leave no pending entry. ----
for m in (1, 2, 3):
    for k in 'AD':
        mode(m)
        if m < 3: want = ({'pass_trunc': 1}, 1, 1, [(1, 'pass_trunc', 1, 4096)])
        else: want = ({'drop_trunc': 1}, 0, None, [(1, 'drop_trunc', 1, 4096)])
        run('5422-byte request in ONE segment (> window at the listener)', 80, sw(LONG, k), [(0, 5422)], m, k, want, wait=1.0, pend=0)

# ---- events: one barrier flow, then every case's events (stage, verdict, segs, len) and bytes (hex == the stream prefix) are compared per client port ----
mode(1); f = Flow(443); f.inject(0, LATE[:1452]); bar = f.sport
e = wait_event(lambda x: x['sport'] == bar and x['stage'] == 0); f.close()
check('events: barrier flow seen (all earlier events are printed before it)', e is not None)
evs = events()
for tag, m, k, sport, wevs, full in RECORDS:
    mine = [x for x in evs if x['sport'] == sport]
    got = [(x['stage'], x['verdict'], x['segs'], x['len']) for x in mine]
    okh = all(x['hex'] == full[:x['len']].hex() for x in mine)
    check('events: %s [mode %d %s]' % (tag, m, k), got == wevs and okh, 'got %s want %s hex-ok=%s' % (got, wevs, okh) if not (got == wevs and okh) else got)
lg.terminate(); srv.terminate()
summary()
