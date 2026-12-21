"""hostgate test matrix, as far as it runs in the busybox/python VM (no Debian, systemd or Caddy).
The 'server' is tests/server.py (accept counter + request counter); 'Caddy access log unchanged' == accept and request
counters unchanged. Names live in a file written by hand and pushed with hostgate-load-list (the rb-allowlist daemon is not in the VM)."""
from kt import *
import resource
log('kernel', os.uname().release)
S = 'example.test'
APPS = ['app1.' + S, 'app2.' + S, S, 'www.' + S, 'ha.example.net']     # apps, apex (apps/www exists), www, sites.d name
srv = start_server()
log(load_prog(0))
write_names(APPS)
rc, out = load_list(); check('setup: hostgate-load-list of the app list', rc == 0 and enforce() == 1, out)

def hello(name, **kw): return mk.hello(mk.std_exts(name=name, **kw))
def denied(tag, port, segs, wait=0.6, gap=0.05):
    """intent: a denied flow never reaches accept(), never produces a request, and gets no bytes/FIN/RST."""
    a0, r0 = acc(port), reqs(port)
    d, got = raw_try(port, segs, wait=wait, gap=gap)
    check('denied %s' % tag, d == 0 and reqs(port) == r0 and got == b'', (d, reqs(port) - r0, got[:30]))
def allowed(tag, port, segs, gap=0.05, http=True):
    """intent: an allowed flow is accepted exactly once and (http) answered 200."""
    d, got = raw_try(port, segs, wait=1.0, gap=gap)
    ok = d == 1 and ((got.startswith(b'HTTP/1.1 200') or not http) and len(got) > 0)
    check('allowed %s' % tag, ok, (d, got[:30]))
cctx = ssl.create_default_context(); cctx.check_hostname = False; cctx.verify_mode = ssl.CERT_NONE
def tls_get(name, host=None):
    s = socket.create_connection(('127.0.0.1', 443), timeout=3)
    w = cctx.wrap_socket(s, server_hostname=name)
    w.sendall(http_req(host or name)); got = w.recv(4096); w.close(); return got

# ---------------- denied ----------------
denied('unknown single label, Host (80)', 80, [http_req('unknown')])
denied('unknown single label, SNI (443)', 443, [hello('unknown')])
denied('update.admin.xyz.<suffix> Host', 80, [http_req('update.admin.xyz.' + S)])
denied('update.admin.xyz.<suffix> SNI', 443, [hello('update.admin.xyz.' + S)])
denied('IP-literal Host 127.0.0.1', 80, [http_req('127.0.0.1')])
denied('IP-literal Host [::1]:80', 80, [http_req('[::1]:80')])
denied('IP-literal SNI 127.0.0.1', 443, [hello('127.0.0.1')])
denied('no SNI extension (443)', 443, [mk.hello([mk.ext(10, mk.u16(4) + b'\x00\x1d\x00\x17')])])
denied('no SNI, std extensions (443)', 443, [mk.hello(mk.std_exts())])
denied('non-TLS bytes (HTTP request) on 443', 443, [http_req('app1.' + S)])
denied('garbage on 443', 443, [b'\x00' * 40])
denied('non-HTTP bytes on 80', 80, [b'\x16\x03\x01\x00\x05hello'])
denied('connect then silence (80)', 80, [], wait=1.5)
denied('connect then silence (443)', 443, [], wait=1.5)
a0 = acc(80); raw_try(80, [], wait=0.1, rst=False); check('denied connect then close (FIN, no data) (80)', acc(80) == a0)
denied('uppercase unknown name Host', 80, [http_req('UNKNOWN.' + S.upper())])
denied('uppercase unknown name SNI', 443, [hello('UNKNOWN.' + S.upper())])
denied('trailing dot on an allowed name, Host', 80, [http_req('app1.' + S + '.')])
denied('trailing dot on an allowed name, SNI', 443, [hello('app1.' + S + '.')])
denied('a suffix of an allowed name (parent label only)', 80, [http_req('xyz.example.net')])
denied('an allowed name as a suffix (prefix label added)', 80, [http_req('x.app1.' + S)])
denied('Host name longer than the key (200 bytes)', 80, [http_req('a' * 200 + '.' + S)])

# ---------------- allowed ----------------
for n in APPS:
    allowed('Host %s (80)' % n, 80, [http_req(n)])
    allowed('SNI %s (443) raw hello' % n, 443, [hello(n)], http=False)
    check('allowed full TLS GET %s (443)' % n, tls_get(n).startswith(b'HTTP/1.1 200'))
allowed('uppercase allowed Host (80)', 80, [http_req('APP1.' + S.upper())])
allowed('uppercase allowed SNI (443)', 443, [hello('APP1.' + S.upper())], http=False)
check('allowed full TLS GET, uppercase SNI', tls_get('APP1.' + S.upper(), host='app1.' + S).startswith(b'HTTP/1.1 200'))
allowed('Host: name:80', 80, [http_req('app1.' + S + ':80')])
allowed('Host with extra spaces and tab', 80, [http_req(None, hostline='Host: \t app1.' + S)])
allowed('lowercase "host:" header', 80, [http_req(None, hostline='host: app1.' + S)])
allowed('Host after 5 other headers', 80, [mk.http(host='app1.' + S, headers=['User-Agent: t', 'Accept: */*', 'Accept-Encoding: gzip', 'Accept-Language: en', 'Cookie: a=b'], host_pos=5)])
allowed('POST with body', 80, [http_req('app1.' + S, method='POST', hdrs=['Content-Length: 5'], body=b'hello')])
allowed('ACME HTTP-01 path', 80, [http_req('app1.' + S, path='/.well-known/acme-challenge/tok-en_1')])
alpn = mk.ext(16, mk.u16(11) + b'\x0aacme-tls/1')
allowed('TLS-ALPN-01 hello (alpn acme-tls/1)', 443, [mk.hello([mk.sni_ext('app1.' + S), alpn] + mk.std_exts()[0:0])], http=False)
# keep-alive: several requests on one accepted connection
a0 = acc(80); s = csock(80, timeout=3); ok = True
for i in range(3):
    s.sendall(http_req('app1.' + S, path='/%d' % i)); r = s.recv(4096); ok &= r.startswith(b'HTTP/1.1 200')
s.close()
check('allowed keep-alive: 3 requests, 1 accept', ok and acc(80) - a0 == 1)

# post-quantum-sized hellos: 2 TLS segments at MTU 1492 (real wire shape; GSO off so the receiver sees the split)
sh('ip link set lo mtu 1492'); lo_gso(0)
pq = mk.ext(51, mk.u16(1216 + 32 + 8) + b'\x11\xec' + mk.u16(1216) + os.urandom(1216) + b'\x00\x1d' + mk.u16(32) + os.urandom(32))
pad = mk.ext(21, bytes(300))
def pqhello(name, sni_first):
    if sni_first: return mk.hello([mk.sni_ext(name), pq, pad] + mk.std_exts()[0:0])
    return mk.hello([pq, pad, mk.sni_ext(name)] + mk.std_exts()[0:0])
h = pqhello('app1.' + S, True); check('pq hello is bigger than one MSS (1440)', len(h) > 1440, len(h))
allowed('PQ-sized hello, SNI first (Firefox shape), 2 segments, MTU 1492', 443, [h], http=False)
denied('PQ-sized hello, unknown SNI first', 443, [pqhello('unknown.' + S, True)])
# fail-open: SNI only in the second segment -> reaches the server (which must refuse it). The matrix runs in the attach default, mode 1 (shadow):
# follow-up segments are judged and counted but nothing is dropped; modes 2 and 3 (split flows dropped) are tested in trunc.py and ctl.py.
allowed('FAIL-OPEN PQ hello, SNI after the key share (Chrome shape): reaches the server', 443, [pqhello('unknown.' + S, False)], http=False)
sh('ip link set lo mtu 65536'); lo_gso(1)
allowed('FAIL-OPEN SNI in the second segment (hello split at byte 60, before the SNI extension)', 443, [hello('unknown.' + S)[:60], hello('unknown.' + S)[60:]], http=False)
# intent: the window is 4096 bytes since the split-segment work, so a 3000-byte path (one GSO skb here, ~3070 bytes) is judged on the listener
denied('3000-byte path, unknown Host inside the 4096-byte window', 80, [http_req('unknown.' + S, path='/' + 'a' * 3000)])
allowed('3000-byte path, allowed Host inside the 4096-byte window', 80, [http_req('app1.' + S, path='/' + 'a' * 3000)])
# intent: a Host beyond the window still fails open on the listener (mode 1 judges it on follow-ups only if it is split; one 6000-byte skb is not)
allowed('FAIL-OPEN 6000-byte path, Host beyond the 4096-byte window', 80, [http_req('unknown.' + S, path='/' + 'a' * 6000)])
allowed('FAIL-OPEN request line and headers in separate segments', 80, [b'GET / HTTP/1.1\r\n', b'Host: unknown.' + S.encode() + b'\r\n\r\n'])
# by design the program lets these through: Caddy / net/http must refuse them (it is a filter for names, not a parser)
allowed('FAIL-OPEN no Host header at all (counted as pass_nohost)', 80, [b'GET / HTTP/1.1\r\n\r\n'], http=False)
allowed('KNOWN QUIRK allowed name + trailing NUL in Host matches (key is NUL padded); net/http rejects NUL Hosts', 80, [http_req('app1.' + S + '\0')], http=False)
c0 = stats()['pass_trunc']
raw_try(80, [http_req('unknown.' + S, path='/' + 'a' * 6000)], wait=0.2)
check('FAIL-OPEN is counted in pass_trunc', stats()['pass_trunc'] > c0)

# ---------------- list changes (the kernel half; the inotify half is the daemon's own integration test) ----------------
# websocket-like long-lived connection, established before the list update, must survive the update (even of its own name)
ws = csock(80, timeout=3); ws.sendall(http_req('app2.' + S, hdrs=['Connection: Upgrade', 'Upgrade: websocket'])); r = ws.recv(4096)
check('websocket-like conn established before update', r.startswith(b'HTTP/1.1 200'))
t0 = time.monotonic(); write_names(APPS + ['newapp.' + S]); rc, out = load_list(); dt_add = time.monotonic() - t0
a0 = acc(80); r1 = raw_try(80, [http_req('newapp.' + S)], wait=1.0)
check('mkdir: first request after sync (no retry) is accepted and answered', r1[0] == 1 and r1[1].startswith(b'HTTP/1.1 200'), r1)
log('  mkdir -> hostgate-load-list returned in %.1f ms; first request accepted immediately' % (dt_add * 1000))
t0 = time.monotonic(); write_names([n for n in APPS if n != 'app2.' + S]); rc, out = load_list(); dt_rm = time.monotonic() - t0
denied('rmdir: first request after sync (no retry) is dropped', 80, [http_req('newapp.' + S)])
denied('rmdir: removed app2 is dropped for new connections', 80, [http_req('app2.' + S)])
log('  rmdir -> hostgate-load-list returned in %.1f ms' % (dt_rm * 1000))
ws.sendall(http_req('app2.' + S)); r = ws.recv(4096)
check('websocket-like conn survives the list update, even removal of its own name', r.startswith(b'HTTP/1.1 200'), r)
ws.close()
# a stuck client (name not listed yet) keeps retransmitting its first segment; once the name is listed it gets through
late = csock(80, timeout=10); late.sendall(http_req('late.' + S)); a0 = acc(80)
check('late: unlisted name not accepted while the client retransmits', raw_try(80, [], wait=0.3)[0] == 0 and acc(80) == a0)
write_names(APPS + ['late.' + S]); t0 = time.monotonic(); rc, out = load_list()
got = late.recv(4096); dt_late = time.monotonic() - t0
check('late: the stuck client is served by its own TCP retransmit after hostgate-load-list adds the name', got.startswith(b'HTTP/1.1 200') and acc(80) == a0 + 1, got[:30])
log('  stuck client served %.2fs after the sync (TCP RTO backoff, no client action)' % dt_late)
late.close()
write_names(APPS); load_list()
# daemon gone: nothing but hostgate-load-list touches the map, so the last list keeps being enforced
denied('stale list holds with no sync process running (removed name still dropped)', 80, [http_req('newapp.' + S)])
allowed('stale list holds: listed name still served', 80, [http_req('app1.' + S)])
rc, out = load_list(); check('hostgate-load-list rc 0 again after the "daemon" restart: idempotent repair', rc == 0 and '+0 -0' in out, out)
# pin removal: canary fails (program detached) -> the sink fails loudly instead of staying silently open
rc0 = subprocess.run(['hostgate-canary']).returncode
os.unlink(PIN + '/link')
rc1 = subprocess.run(['hostgate-canary'], capture_output=True).returncode
check('canary: 0 with the link pinned, 1 after the pin is removed', rc0 == 0 and rc1 == 1, (rc0, rc1))
r = raw_try(80, [http_req('unknown.' + S)], wait=1.0)   # accepts may be 2: the passing canary's own retransmit is released too
check('with the link pin removed the program is detached: unknown Host reaches the server (the one silent-open case)', r[0] >= 1 and r[1].startswith(b'HTTP/1.1 200'), r)
log(load_prog(1))
denied('reattached: unknown Host dropped again', 80, [http_req('unknown.' + S)])

# ---------------- load: 10k denied connections ----------------
def count_state(st):
    n = 0
    for f in ('/proc/net/tcp', '/proc/net/tcp6'):
        for l in open(f).read().split('\n')[1:]:
            c = l.split()
            if len(c) > 3 and c[3] == st and c[1].rsplit(':', 1)[1] in ('0050', '01BB'): n += 1
    return n
def netstat(*keys):
    t = open('/proc/net/netstat').read().split('\n'); h = t[0].split(); v = t[1].split(); d = dict(zip(h, v))
    for i in range(0, len(t) - 1, 2):
        if t[i].startswith('TcpExt'): d = dict(zip(t[i].split(), t[i + 1].split())); break
    return {k: int(d.get(k, 0)) for k in keys}
def snmp(k):
    t = open('/proc/net/snmp').read().split('\n')
    for i in range(0, len(t) - 1, 2):
        if t[i].startswith('Tcp:'): return int(dict(zip(t[i].split(), t[i + 1].split()))[k])
resource.setrlimit(resource.RLIMIT_NOFILE, (30000, 30000))
log('  conntrack: %s' % ('present' if os.path.exists('/proc/net/nf_conntrack') else 'not in this VM (no netfilter); not measured'))
log('  tcp_syncookies=%s somaxconn=%s tcp_max_syn_backlog=%s server listen backlog=128' % (open('/proc/sys/net/ipv4/tcp_syncookies').read().strip(), open('/proc/sys/net/core/somaxconn').read().strip(), open('/proc/sys/net/ipv4/tcp_max_syn_backlog').read().strip()))
ns0 = netstat('SyncookiesSent', 'SyncookiesRecv', 'TCPReqQFullDrop', 'TCPReqQFullDoCookies', 'ListenOverflows', 'ListenDrops', 'TCPSynRetrans')
rt0 = snmp('RetransSegs'); a0 = acc(); socks = []; fail = 0; t0 = time.monotonic()
req = http_req('flood.' + S)
for i in range(10000):
    try:
        s = socket.socket(); s.settimeout(3); s.connect(('127.0.0.1', 80 if i % 2 else 443)); s.send(req if i % 2 else hello('flood.' + S)); socks.append(s)
    except OSError as e: fail += 1
dt = time.monotonic() - t0
sr = count_state('03'); ns1 = netstat(*ns0)
check('load: 10000 denied connections, zero accepted', acc() - a0 == 0, acc() - a0)
log('  10k denied: %d client connects ok, %d failed, %.1fs; SYN_RECV request socks now=%d; netstat delta %s; RetransSegs +%d' % (len(socks), fail, dt, sr, {k: ns1[k] - ns0[k] for k in ns0}, snmp('RetransSegs') - rt0))
# an allowed client during the flood (the syn queue of the listener is saturated)
t1 = time.monotonic(); r = raw_try(80, [http_req('app1.' + S)], wait=2.0); dt1 = time.monotonic() - t1
check('load: allowed request during the flood is served', r[0] == 1 and r[1].startswith(b'HTTP/1.1 200'), (r[0], r[1][:30]))
a1 = acc(); time.sleep(70)   # natural expiry of request socks (~64 s per X1), not a retry loop
sr2 = count_state('03'); log('  request socks 70 s later: %d (was %d); accepts still +%d' % (sr2, sr, acc() - a1))
check('load: request socks drain on their own (<=10% left after 70 s)', sr2 <= max(sr // 10, 5), (sr, sr2))
check('load: still zero accepts from the flood after 70 s', acc() - a1 == 0)
for s in socks: s.close()
srv.terminate()
summary()
