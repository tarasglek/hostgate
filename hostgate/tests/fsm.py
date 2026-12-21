"""Replay every hostgate.qnt trace (tests/fixtures/fsm-traces.json.gz, made by hostgate/fsm/export.py) through the REAL loaded program.
One model step = one skb injected at the hook (raw sender, rawflow.py), proven by: the counters move by exactly one in total and by the model's verdict
(every skb at the hook bumps exactly one counter, COUNT_OTHER=1); the flow's events (stage, verdict, segs, len) and bytes. After every step we compare
the counter, the server's in-order bytes (rx_queue of a server that never reads), and the pending entry (present, segs, len) with the model.
`lost` deletes the flow's pending entry (eviction as one event); `up`/`down` change tcfg[0].
Mutants: FSM_OBJS="name=/tests/obj.o ..." replays against each object and expects every one to go red (a survivor is a harness hole).
FSM_LIMIT=N replays only the witnesses and the first N traces."""
from kt import *
from rawflow import *
log('kernel', os.uname().release)
FIX = '/tests/fixtures/'
ALLOWED = b'allowed0001.example.test'; DENIED = b'denied00001.example.test'
LATE = bytes.fromhex(open(FIX + 'chrome159-tls-late.hex').read().strip())

def padded(h, pad):
    """the hello with a padding extension (21) of `pad` bytes inserted right before SNI; every enclosing length fixed."""
    off = 44 + h[43]; off += 2 + int.from_bytes(h[off:off + 2], 'big'); off += 1 + h[off]
    ext0 = off + 2; p = ext0
    while int.from_bytes(h[p:p + 2], 'big') != 0: p += 4 + int.from_bytes(h[p + 2:p + 4], 'big')
    add = 4 + pad; b = bytearray(h[:p] + struct.pack('!HH', 21, pad) + bytes(pad) + h[p:])
    def bump(o, n): b[o:o + n] = (int.from_bytes(b[o:o + n], 'big') + add).to_bytes(n, 'big')
    bump(3, 2); bump(6, 3); bump(off, 2)
    return bytes(b)
S2 = padded(LATE, 3600)
STREAMS = {1: LATE, 2: S2}
check('streams: no cut point starts with 0x16 (a lone tail at the listener is "not TLS")', all(st[c] != 0x16 for st, cs in ((LATE, (400, 800, 1200, 1600, 1812)), (S2, (1452, 2904, 4095, 4096, 4097))) for c in cs))
check('streams: S1 name at 1800 (ends 1824), S2 name at 5404 (beyond 4096), lengths 1838 / 5442', (LATE.find(ALLOWED), S2.find(ALLOWED), len(LATE), len(S2)) == (1800, 5404, 1838, 5442))
import gzip
DATA = json.load(gzip.open(FIX + 'fsm-traces.json.gz'))

srv = start_server()
sysctl_w('net.ipv4.tcp_timestamps', 0)
open('/run/hostgate/hold443', 'w').close()
tc = Map.get('tcfg') if os.path.exists(PIN + '/tcfg') else None
pendm = None

def setup(obj):
    global tc, pendm, _stats
    out = sh('hostgate-attach -o %s -c /sys/fs/cgroup/hostgate -e 1 -m 1 -l all 2>&1 | tail -2' % obj)
    tc = Map.get('tcfg'); pendm = Map.get('pend'); _stats_reset()
    return out
def _stats_reset():
    import lib; lib._stats = None

def pkey(sport):
    return socket.inet_aton('127.0.0.1') + bytes(12) + struct.pack('!HH', sport, 443)
def pend_get(sport):
    """(present, segs, len) of the flow's pending entry."""
    kb = ctypes.create_string_buffer(pkey(sport), 20); vb = ctypes.create_string_buffer(8192)
    r, e, _ = bpf(1, struct.pack('<IxxxxQQQ', pendm.fd, ctypes.addressof(kb), ctypes.addressof(vb), 0))
    if r != 0: return (False, 0, 0)
    v = vb.raw; return (True, v[38], struct.unpack('<H', v[32:34])[0])
def pend_del(sport):
    kb = ctypes.create_string_buffer(pkey(sport), 20)
    r, e, _ = bpf(3, struct.pack('<IxxxxQ', pendm.fd, ctypes.addressof(kb)))
    return r == 0
def rcvd(sport):
    """bytes the server's TCP took in order: rx_queue (rcv_nxt - copied_seq) of the server socket in /proc/net/tcp, the server never reads (hold443);
    0 when no server socket exists. (No inet_diag in the VM, so no ss -i.)"""
    want = '0100007F:01BB 0100007F:%04X' % sport
    for l in open('/proc/net/tcp').read().split('\n')[1:]:
        w = l.split()
        if len(w) > 4 and w[1] + ' ' + w[2] == want and w[3] == '01':
            return int(w[4].split(':')[1], 16)
    return 0
def total(d): return sum(d.values())

PORT = [20000]
def replay(t, stop_first=True):
    """run one trace; returns (sport, expected events, list of mismatch strings)."""
    full = STREAMS[t['s']].replace(ALLOWED, ALLOWED if t['kind'] == 'A' else DENIED)
    acc = False; tc.idx_update(0, t['mode']); h0 = stats(); PORT[0] += 1; f = Flow(443, PORT[0]); bad = []; evs = []
    end = time.time() + 2.0   # the handshake: SYN (pass_syn) and the bare final ACK (drop_empty: the first data skb completes the handshake)
    while total(stats()) < total(h0) + 2 and time.time() < end: pass
    if sdelta(h0, stats()) != {'pass_syn': 1, 'drop_empty': 1}: bad.append('handshake counters %s' % fmt_d(sdelta(h0, stats())))
    try:
        for i, x in enumerate(t['steps']):
            e = x['e']
            if e in ('up', 'down'): tc.idx_update(0, x['mode'])
            elif e == 'lost':
                if not pend_del(f.sport): bad.append('step %d lost: no pending entry to delete' % i)
            else:
                # the skb that the listener passes (it creates the child) runs the hook a second time on the child, where it is a duplicate: pass_other
                want = {x['ctr']: 1}
                if x['acc'] and not acc: want['pass_other'] = want.get('pass_other', 0) + 1
                acc = x['acc']
                s0 = stats(); f.inject(x['a'], full[x['a']:x['b']])
                end = time.time() + 2.0
                while total(stats()) < total(s0) + sum(want.values()) and time.time() < end: pass
                d = sdelta(s0, stats())
                if d != want: bad.append('step %d %s [%d,%d) counters %s want %s' % (i, e, x['a'], x['b'], fmt_d(d), fmt_d(want)))
            evs += [(tuple(v), x['a']) for v in x['ev']]   # stage-0 bytes are the skb's (from a), stage-1 bytes the stream's (from 0)
            end = time.time() + 1.0
            while True:   # TCP runs right after the hook (or from the socket backlog): wait, bounded, for the model's value; a mismatch at the end is a FAIL
                r = rcvd(f.sport)
                if r == x['rcv'] or time.time() > end: break
            if r != x['rcv']: bad.append('step %d %s rcv %d want %d' % (i, e, r, x['rcv']))
            p = pend_get(f.sport); want = (x['pend'], x['psegs'], x['plen'])
            if p != want: bad.append('step %d %s pend %s want %s' % (i, e, p, want))
            if bad and stop_first: break
    finally:
        f.ack_rel = rcvd(f.sport); f.close()   # RST at the server's rcv_nxt
    return f.sport, evs, full, bad

def label(t): return 'S%d %s m%d %s' % (t['s'], t['kind'], t['mode'], ' '.join(x['e'] for x in t['steps']))

def run_all(traces, stop_first, report):
    """replay all traces, then compare the events of each; returns the number of red traces."""
    lg = start_log(); red = 0; rec = []
    for name, t in traces:
        sport, evs, full, bad = replay(t, stop_first)
        rec.append((name, t, sport, evs, full, bad))
        if bad and stop_first: break
    f = Flow(443); tc.idx_update(0, 1); f.inject(0, LATE[:400]); bar = f.sport
    e = wait_event(lambda x: x['sport'] == bar); f.close()
    allev = events() if e is not None else []
    if e is None: red += 1; report('events: barrier flow seen', False, 'reader lost')
    for name, t, sport, evs, full, bad in rec:
        mine = [x for x in allev if x['sport'] == sport]
        got = [(x['stage'], x['verdict'], x['segs'], x['len']) for x in mine]
        okh = len(mine) == len(evs) and all(x['hex'] == full[(a if x['stage'] == 0 else 0):][:x['len']].hex() for x, (_, a) in zip(mine, evs))
        want = [v for v, _ in evs]
        if got != want or not okh: bad = bad + ['events %s want %s hex-ok=%s' % (got, want, okh)]
        if bad: red += 1
        report('%s [%s]' % (name, label(t)), not bad, '; '.join(bad[:3]))
    lg.terminate()
    return red

wit = [('witness ' + k, v) for k, v in sorted(DATA['witnesses'].items())]
trs = [('trace %d' % i, t) for i, t in enumerate(DATA['traces'])]
lim = int(os.environ.get('FSM_LIMIT', '0'))
if lim: trs = trs[:lim]
mut = [m.split('=', 1) for m in os.environ.get('FSM_OBJS', '').split()]
if not mut:
    log(setup('/tests/hostgate.bpf.o'))
    write_names([ALLOWED.decode()]); rc, out = load_list(); check('setup', rc == 0 and enforce() == 1, out)
    t0 = time.time(); red = run_all(wit + trs, False, check)
    log('replayed %d witnesses + %d traces (model depth %d) in %.0f s, %d red' % (len(wit), len(trs), DATA['depth'], time.time() - t0, red))
else:
    for name, obj in mut:
        PORT[0] = 20000 + 2000 * (1 + mut.index([name, obj])); log(setup(obj)); write_names([ALLOWED.decode()]); load_list()
        quiet = lambda n, ok, d: None if ok else log('  first red: %s -- %s' % (n, d))
        red = run_all(wit + trs, True, quiet)
        check('mutant %s goes red' % name, red > 0, '' if red else 'SURVIVED: a harness hole')
srv.terminate()
summary()
