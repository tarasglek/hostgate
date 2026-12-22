"""Latency that mode 4 (hold) adds for ALLOWED split clients, against mode 2, with netem on lo and real kernel clients.
One write of the whole hello/request, segmented by the stack at MSS 1452 (MTU 1492, GSO/GRO/TSO off, timestamps off), so the segments are back to back.
Measured from sendall to the first reply byte. Which mechanism repaired the held segment is read from TCP_INFO total_retrans of the client and the
TcpExt deltas (TCPTimeouts = RTO, TCPLossProbes = TLP, TCPSackRecovery/TCPFastRetrans = SACK/RACK recovery) per row. The table is printed, never asserted:
the asserts are on counters (every allowed flow answered, accepted == n, the verdict counters, no RTO where SACK repairs it).
HOLDLAT_MODES=2 runs the baseline only (an object without mode 4). HOLDLAT_N=small shrinks every row to 5 flows (smoke test of the harness)."""
from kt import *
log('kernel', os.uname().release)
FIX = '/tests/fixtures/'
MODES = [int(m) for m in os.environ.get('HOLDLAT_MODES', '2,4').split(',')]
SMALL = os.environ.get('HOLDLAT_N') == 'small'
NAME = 'allowed0001.example.test'
FX = {   # name: (port, bytes, first-segment-decides)
    'tls-late': (443, bytes.fromhex(open(FIX + 'chrome159-tls-late.hex').read().strip())),
    'tls-early': (443, bytes.fromhex(open(FIX + 'chrome159-tls-early.hex').read().strip())),
    'http-longurl': (80, open(FIX + 'chrome159-http-longurl.bin', 'rb').read()),
    'http-plain': (80, open(FIX + 'chrome159-http-plain.bin', 'rb').read()),
}
check('fixtures: late hello name at 1800 (segment 2), early name at 127 (segment 1), plain request fits one segment, long one is 5422 bytes',
      FX['tls-late'][1].find(NAME.encode()) == 1800 and FX['tls-early'][1].find(NAME.encode()) == 127 and len(FX['http-plain'][1]) < 1452 and len(FX['http-longurl'][1]) == 5422)

# ---------- netem on lo without tc: RTM_NEWQDISC by hand; the module is shipped by vm/vmrun.sh ----------
def load_netem():
    fd = os.open('/usr/lib/hostgate-vm/sch_netem.ko', os.O_RDONLY)
    r = libc.syscall(313, fd, b'', 0); e = ctypes.get_errno(); os.close(fd)   # finit_module
    if r and e != 17: raise OSError(e, 'finit_module sch_netem')
def attr(t, v): return struct.pack('HH', 4 + len(v), t) + v + bytes(-len(v) % 4)
def qdisc(msg, flags, opts=b''):
    """RTM_NEWQDISC (36) / RTM_DELQDISC (37) of the root qdisc of lo; returns the kernel's errno (0 = ok)"""
    body = struct.pack('=BxxxiIII', 0, socket.if_nametoindex('lo'), 0x10000, 0xffffffff, 0) + opts
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    s.send(struct.pack('=IHHII', 16 + len(body), msg, 1 | 4 | flags, 1, 0) + body)
    r = s.recv(4096); s.close()
    return -struct.unpack_from('=i', r, 16)[0]
def set_delay(one_way_ms):
    """every packet through lo is delayed by one_way_ms: RTT = 2 x that. 0 removes the qdisc (plain lo)."""
    if one_way_ms == 0: qdisc(37, 0); return
    ticks = int(one_way_ms * 1e6) >> 6   # psched ticks are 64 ns
    q = struct.pack('=IIIIII', ticks, 100000, 0, 0, 0, 0)   # struct tc_netem_qopt: latency, limit, loss, gap, duplicate, jitter
    e = qdisc(36, 0x400 | 0x100, attr(1, b'netem\0') + attr(2, q))
    if e: raise OSError(e, 'RTM_NEWQDISC netem')

# ---------- environment ----------
srv = start_server()
load_netem()
sysctl_w('net.ipv4.tcp_timestamps', 0); sysctl_w('net.ipv4.tcp_congestion_control', 'cubic')
sh('ip link set lo mtu 1492'); lo_gso(0)
try: eth_set(0x2c, 0)   # ETHTOOL_SGRO
except OSError: pass
log(load_prog(0)); write_names([NAME]); rc, out = load_list(); check('setup', rc == 0 and enforce() == 1, out)
tc = Map.get('tcfg')
def mode(m): tc.idx_update(0, m)
check('congestion control is cubic', open('/proc/sys/net/ipv4/tcp_congestion_control').read().strip() == 'cubic')

NOISE = ('pass_other', 'pass_syn', 'drop_empty')
def ctr(s0):
    d = sdelta(s0, stats())
    for k in NOISE: d.pop(k, 0)
    return d
MIB = ('TCPTimeouts', 'TCPLossProbes', 'TCPLossProbeRecovery', 'TCPFastRetrans', 'TCPSlowStartRetrans', 'TCPSackRecovery', 'TCPSackRecoveryFail', 'TCPSpuriousRTOs', 'TCPRenoRecovery', 'TCPSynRetrans')
def netstat():
    L = open('/proc/net/netstat').read().split('\n')
    for i in range(0, len(L) - 1, 2):
        if L[i].startswith('TcpExt:'): d = dict(zip(L[i].split()[1:], map(int, L[i + 1].split()[1:]))); return {k: d.get(k, 0) for k in MIB}
def tcp_info(s):
    b = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 192)
    return {'total_retrans': struct.unpack_from('<I', b, 100)[0], 'rtt': struct.unpack_from('<I', b, 68)[0]}

def unacked(s): return struct.unpack_from('<I', s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 192), 24)[0]
def flow(port, writes, ack_wait=False):
    """one client: connect, write, wait for the first reply byte. ack_wait: the client sends the next write only when everything it sent is ACKed
    (Linux sends a small second segment behind a full-sized first one at once, so only the application can make a client wait; bounded at 3 s, the
    reply is then late and the row says so). Returns (seconds first write -> first byte or None, first byte, rtt_us at connect, total_retrans, netstat delta)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(6); s.connect(('127.0.0.1', port)); rtt = tcp_info(s)['rtt']
    n0 = netstat(); t0 = time.perf_counter()
    for i, w in enumerate(writes):
        if ack_wait and i:
            end = time.time() + 3
            while unacked(s) and time.time() < end: time.sleep(0.0005)
        s.sendall(w)
    try: b = s.recv(1); dt = time.perf_counter() - t0
    except (socket.timeout, ConnectionResetError): b = b''; dt = None
    n1 = netstat(); ti = tcp_info(s)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()
    return dt, b, rtt, ti['total_retrans'], {k: n1[k] - n0[k] for k in MIB if n1[k] != n0[k]}

ROWS = []
def pct(v, p): return v[min(len(v) - 1, int(p * len(v)))]
def row(label, rtt_ms, m, fx, n, writes=None, ack_wait=False, expect=None):
    """n sequential flows of fixture fx in mode m at netem RTT rtt_ms; asserts counters, appends the printed table row"""
    port, data = FX[fx]; writes = writes or [data]; n = 5 if SMALL else n
    mode(m); set_delay(rtt_ms / 2.0); s0 = stats(); ns0 = netstat(); a0 = acc(port); res = [flow(port, writes, ack_wait) for _ in range(n)]
    d = ctr(s0); a = acc(port) - a0; ns1 = netstat(); dn = {k: ns1[k] - ns0[k] for k in MIB if ns1[k] != ns0[k]}
    ok = [r for r in res if r[0] is not None and r[1] == (b'\x16' if port == 443 else b'H')]
    lat = sorted(r[0] * 1e3 for r in ok); rtts = sorted(r[2] for r in res)
    per = {'none': 0, 'RTO': 0, 'TLP': 0, 'SACK/RACK recovery': 0, 'other': 0}
    for r in res:   # per flow, clients are sequential: the repair of one flow is the counter delta between its sendall and its first reply byte
        k = r[4]; per['RTO' if k.get('TCPTimeouts') else 'TLP' if k.get('TCPLossProbes') and not k.get('TCPSackRecovery') else 'SACK/RACK recovery' if k.get('TCPSackRecovery') or k.get('TCPFastRetrans') else 'other' if r[3] else 'none'] += 1
    retr = sum(r[3] for r in res); tag = '%s %s RTT%d mode %d' % (label, fx, rtt_ms, m)
    row_ = dict(label=label, fx=fx, rtt=rtt_ms, rtt_real=pct(rtts, .5) / 1e3, mode=m, n=n, answered=len(ok), accepted=a, med=statistics.median(lat) if lat else -1, p95=pct(lat, .95) if lat else -1,
                mx=lat[-1] if lat else -1, retr=retr, per=per, dn=dn, d=d)
    ROWS.append(row_)
    log('  %s: answered %d/%d accepted %d | %.1f / %.1f / %.1f ms (median/p95/max) | handshake rtt %.1f ms | retrans %d | per flow %s | TcpExt %s | hostgate %s'
        % (tag, len(ok), n, a, row_['med'], row_['p95'], row_['mx'], row_['rtt_real'], retr, {k: v for k, v in per.items() if v}, fmt_d(dn), fmt_d(d)))
    if rtt_ms: check(tag + ': netem RTT applied (handshake rtt from TCP_INFO within 0.9x..+3 ms of the target)', .9 * rtt_ms <= row_['rtt_real'] <= rtt_ms + 3, row_['rtt_real'])
    if fx != 'http-longurl':
        check(tag + ': every allowed flow answered, accepted == n', len(ok) == n and a == n, (len(ok), n, a))
        bad = {k: v for k, v in d.items() if k.startswith('drop_') and k != 'drop_hold'}
        check(tag + ': no drop verdict', not bad, bad)
        for k, v in (expect or {}).items(): check('%s: counter %s == %d' % (tag, k, v if v >= 0 else n), d.get(k, 0) == (v if v >= 0 else n), fmt_d(d))
    return row_

late_expect = {2: {'pass_trunc': -1, 'pass_ok2': -1}, 4: {'drop_hold': -1, 'pass_ok2': -1}}
exp = {'tls-late': late_expect, 'tls-early': {2: {'pass_ok': -1}, 4: {'pass_ok': -1}}, 'http-plain': {2: {'pass_ok': -1}, 4: {'pass_ok': -1}}, 'http-longurl': {}}
NS = {0: 50, 20: 50, 80: 30}
for rtt in (0, 20, 80):
    for fx in FX:
        for m in MODES:
            r = row('allowed', rtt, m, fx, NS[rtt], expect=exp[fx].get(m))
            if fx == 'tls-late':
                # intent: the segment before the deciding one is repaired by loss detection from the SACK, never by an RTO; mode 2 repairs nothing
                if m == 4:
                    check('RTT%d late hello mode 4: no RTO, segment 1 retransmitted exactly once per flow' % rtt, r['dn'].get('TCPTimeouts', 0) == 0 and r['retr'] == r['n'], (r['dn'], r['retr']))
                    check('RTT%d late hello mode 4: every flow repaired by SACK/RACK recovery, none by TLP/RTO' % rtt, r['per']['SACK/RACK recovery'] == r['n'], r['per'])
                else:
                    check('RTT%d late hello mode 2: nothing lost, no retransmission' % rtt, r['retr'] == 0 and not r['dn'], (r['retr'], r['dn']))
            if fx in ('tls-early', 'http-plain') and m == 4:
                check('RTT%d %s mode 4: decided in segment 1, nothing held, nothing retransmitted' % (rtt, fx), r['d'].get('drop_hold', 0) == 0 and r['retr'] == 0, (r['d'], r['retr']))

# intent: a client that sends segment 1 and waits for its ACK never gets that ACK in mode 4: its first retransmit (TLP or RTO) is let through and the flow
# is judged on the child as in mode 2. Cost: about 200 ms + 2 RTT, never a hang. 100 clients, one after the other.
LATE = FX['tls-late'][1]; SMALLW = [LATE[:1452], LATE[1452:]]
for m in MODES:
    r = row('100 small-write clients', 20, m, 'tls-late', 100, writes=SMALLW, ack_wait=True, expect=late_expect[m])
    if m == 4: check('small-write clients mode 4: each flow repaired by a timer (TLP or RTO), not by SACK', r['per']['SACK/RACK recovery'] == 0 and r['per']['TLP'] + r['per']['RTO'] == r['n'], r['per'])
    else: check('small-write clients mode 2: nothing lost', r['retr'] == 0 and not r['dn'], (r['retr'], r['dn']))

# intent: a client without SACK (a stand-in for worse clients) cannot detect the loss from the second segment: the repair is an RTO, the flow is still answered
sysctl_w('net.ipv4.tcp_sack', 0)
for m in MODES:
    r = row('client SACK off', 20, m, 'tls-late', 30, expect=late_expect[m])
    if m == 4: check('SACK off mode 4: no SACK recovery, one RTO per flow', r['dn'].get('TCPSackRecovery', 0) == 0 and r['dn'].get('TCPTimeouts', 0) >= r['n'], r['dn'])
sysctl_w('net.ipv4.tcp_sack', 1)
set_delay(0)

print('\n| row | fixture | RTT target / handshake (ms) | mode | n | answered | median | p95 | max (ms) | retrans | repair per flow | TcpExt deltas |\n|---|---|---|---|---|---|---|---|---|---|---|---|')
for r in ROWS:
    print('| %s | %s | %d / %.1f | %d | %d | %d | %.1f | %.1f | %.1f | %d | %s | %s |' % (r['label'], r['fx'], r['rtt'], r['rtt_real'], r['mode'], r['n'], r['answered'], r['med'], r['p95'], r['mx'], r['retr'],
          ', '.join('%s %d' % kv for kv in r['per'].items() if kv[1]), fmt_d(r['dn'])))
srv.terminate()
summary()
