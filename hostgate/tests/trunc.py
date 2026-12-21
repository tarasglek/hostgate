"""Judging and logging of flows whose name is not in the first segment (tcfg[0]: 0 log only, 1 shadow, 2 drop on a name verdict, 3 also drop at the limits)."""
from kt import *
import json
log('kernel', os.uname().release)
S = 'example.test'; A = 'app1.' + S; U = 'unknown.' + S
srv = start_server()
log(load_prog(0)); write_names([A]); rc, out = load_list(); check('setup', rc == 0 and enforce() == 1, out)
tc = Map.get('tcfg')
def mode(m): tc.idx_update(0, m)
# stage 0: pass_trunc; stage 1 (bit + 16): the same set plus pass_trunc
tc.idx_update(1, (1 << 8) | (((1 << 8) | (1 << 10) | (1 << 4) | (1 << 12) | (1 << 5) | (1 << 6) | (1 << 7)) << 16))
lg = start_log()
def hello(name, **kw): return mk.hello(mk.std_exts(name=name, **kw))
pq = mk.ext(51, mk.u16(1216 + 32 + 8) + b'\x11\xec' + mk.u16(1216) + os.urandom(1216) + b'\x00\x1d' + mk.u16(32) + os.urandom(32))
pad = mk.ext(21, bytes(300))
def chrome(name): return mk.hello([pq, pad, mk.sni_ext(name)] + mk.std_exts()[0:0])
def t(tag, port, segs, want_acc, want_reply, want, gap=0.05, wait=0.8):
    s0 = stats(); r0 = reqs(port)
    d, got = raw_try(port, segs, wait=wait, gap=gap)
    sd = sdelta(s0, stats()); sd.pop('pass_other', 0); sd.pop('pass_syn', 0); sd.pop('drop_empty', 0)
    ok = d == want_acc and (len(got) > 0) == want_reply and all(sd.get(k, 0) >= v if v else sd.get(k, 0) == 0 for k, v in want.items())
    check(tag, ok, (d, got[:20], fmt_d(sd)))

sh('ip link set lo mtu 1492'); lo_gso(0)
# ---- mode 0: truncated first segments pass unjudged, but the event is logged ----
mode(0)
t('mode0 Chrome-shape unknown SNI: fail-open, reaches server', 443, [chrome(U)], 1, True, {'pass_trunc': 1, 'drop_name': 0})
e = wait_event(lambda x: x['verdict'] == 'pass_trunc') or []; check('mode0: one event with the first segment', len(e) == 1 and e[0]['verdict'] == 'pass_trunc' and e[0]['plen'] == 1440 and e[0]['rec'] == len(chrome(U)) - 5 and e[0]['dport'] == 443, e and {k: v for k, v in e[0].items() if k != 'hex'})
log('  event: %s hex[:40]=%s' % ({k: v for k, v in e[0].items() if k != 'hex'}, e[0]['hex'][:40]))
# ---- shadow (1): judge follow-up segments, drop nothing; then strict (3) ----
mode(1)
t('shadow: Chrome-shape unknown SNI is judged and counted but served', 443, [chrome(U)], 1, True, {'pass_trunc': 1, 'drop_name': 1, 'drop_flow': 0})
t('shadow: split request, unknown Host, served', 80, [b'GET / HTTP/1.1\r\n', b'Host: ' + U.encode() + b'\r\n\r\n'], 1, True, {'drop_name': 1, 'drop_flow': 0})
mode(3)
t('Chrome-shape PQ hello, allowed SNI in 2nd segment: served', 443, [chrome(A)], 1, True, {'pass_trunc': 1, 'pass_ok2': 1})
t('Chrome-shape PQ hello, unknown SNI in 2nd segment: accepted but hello never completes', 443, [chrome(U)], 1, False, {'pass_trunc': 1, 'drop_name': 1})
e = wait_event(lambda x: x['stage'] == 1 and x['verdict'] == 'drop_name' and U.encode().hex() in x['hex']) or [{}]; check('stage-1 event carries the reassembled hello with the name', e[-1]['stage'] == 1 and e[-1]['verdict'] == 'drop_name' and U.encode().hex() in e[-1]['hex'] and e[-1]['segs'] == 2, {k: v for k, v in e[-1].items() if k != 'hex'})
t('hello split at byte 60, allowed', 443, [hello(A)[:60], hello(A)[60:]], 1, True, {'pass_ok2': 1})
t('hello split at byte 60, unknown', 443, [hello(U)[:60], hello(U)[60:]], 1, False, {'drop_name': 1})
t('hello split inside the SNI name, unknown', 443, [mk.hello([mk.sni_ext(U)])[:70], mk.hello([mk.sni_ext(U)])[70:]], 1, False, {'drop_name': 1})
h = hello(A); t('hello in 3 segments, allowed', 443, [h[:20], h[20:50], h[50:]], 1, True, {'pass_ok2': 1})
h = hello(U); t('hello in 3 segments, unknown', 443, [h[:20], h[20:50], h[50:]], 1, False, {'drop_name': 1})
h = hello(A); t('hello in 6 tiny segments (over MAXSEG), allowed name, strict: dropped', 443, [h[:10], h[10:20], h[20:30], h[30:40], h[40:50], h[50:]], 1, False, {'drop_trunc': 1})
t('no-SNI hello split at 60: dropped', 443, [mk.hello(mk.std_exts())[:60], mk.hello(mk.std_exts())[60:]], 1, False, {'drop_nosni': 1})
t('request line / headers split, allowed Host: 200', 80, [b'GET / HTTP/1.1\r\n', b'Host: ' + A.encode() + b'\r\n\r\n'], 1, True, {'pass_ok2': 1})
t('request line / headers split, unknown Host: no reply', 80, [b'GET / HTTP/1.1\r\n', b'Host: ' + U.encode() + b'\r\n\r\n'], 1, False, {'drop_name': 1})
t('3000-byte path, unknown Host (now inside the 4096 window, GSO off -> 3 segments)', 80, [http_req(U, path='/' + 'a' * 3000)], 1, False, {'drop_name': 1})
t('3000-byte path, allowed Host', 80, [http_req(A, path='/' + 'a' * 3000)], 1, True, {'pass_ok2': 1})
t('6000-byte path, allowed Host beyond the window, strict: dropped', 80, [http_req(A, path='/' + 'a' * 6000)], 1, False, {'drop_trunc': 1})
t('no Host header at all: still pass_nohost', 80, [b'GET / HTTP/1.1\r\n\r\n'], 1, True, {'pass_nohost': 1})
mode(2)
h = hello(U); t('mode2: 6 tiny segments, fail open at the limit', 443, [h[:10], h[10:20], h[20:30], h[30:40], h[40:50], h[50:]], 1, True, {'drop_trunc': 0, 'drop_name': 0})
mode(3)
# intent: flows that were judged (or never pending) keep working: full TLS, a real PQ hello, keep-alive after a split request, a big POST
cctx = ssl.create_default_context(); cctx.check_hostname = False; cctx.verify_mode = ssl.CERT_NONE
s = socket.create_connection(('127.0.0.1', 443), timeout=3); w = cctx.wrap_socket(s, server_hostname=A)
w.sendall(http_req(A)); got = w.recv(4096); w.close(); check('full TLS GET (python ssl) in mode 3', got.startswith(b'HTTP/1.1 200'), got[:30])
out = sh('openssl s_client -connect 127.0.0.1:443 -servername %s -groups X25519MLKEM768 </dev/null 2>&1 | grep -E "Negotiated|group|Verification|New," | head -4' % A)
s0 = stats(); out2 = sh('openssl s_client -connect 127.0.0.1:443 -servername %s -groups X25519MLKEM768 -msg </dev/null 2>&1 | grep -E "ClientHello|New," | head -3' % A); sd = sdelta(s0, stats())
check('openssl s_client X25519MLKEM768 real PQ hello (MTU 1492) completes', 'TLSv1.3' in out + out2, (out + out2).replace('\n', ' | ')[:300] + ' :: ' + fmt_d(sd))
s0 = stats(); s = csock(80, timeout=3); s.sendall(b'GET / HTTP/1.1\r\n'); time.sleep(0.05); s.sendall(b'Host: ' + A.encode() + b'\r\n\r\n'); ok = s.recv(4096).startswith(b'HTTP/1.1 200')
for i in range(3): s.sendall(http_req(A, path='/%d' % i)); ok &= s.recv(4096).startswith(b'HTTP/1.1 200')
s.sendall(http_req(A, method='POST', hdrs=['Content-Length: 200000'], body=os.urandom(200000))); r = s.recv(4096); s.close()
check('split first request, then keep-alive requests and a 200 kB POST on the same flow', ok and r.startswith(b'HTTP/1.1 200'), (ok, r[:30], fmt_d(sdelta(s0, stats()))))
# intent: a denied split hello leaves one ESTABLISHED server socket until the client resets, and the RST gets through
s0 = stats(); a0 = acc(443); s = csock(443, timeout=3); s.sendall(chrome(U)); time.sleep(3.0)
def est(): return sum(1 for l in open('/proc/net/tcp').read().split('\n')[1:] if len(l.split()) > 3 and l.split()[3] == '01' and l.split()[1].endswith(':01BB'))
e1 = est(); sd = sdelta(s0, stats()); s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close(); time.sleep(0.3)
log('  denied split hello after 3 s: server ESTABLISHED socks on 443=%d, stats %s (drop_flow = client retransmits of segment 2)' % (e1, fmt_d(sd)))
check('denied split flow: the client RST still reaches the server socket (data-less segments pass)', e1 == 1 and est() == 0, (e1, est()))
# intent: with GSO/GRO the whole hello is one skb, judged on the listener -> never accepted
sh('ip link set lo mtu 65536'); lo_gso(1)
t('GSO/GRO-merged Chrome-shape unknown hello: judged on the listener, not accepted', 443, [chrome(U)], 0, False, {'drop_name': 1, 'pass_trunc': 0})
sh('ip link set lo mtu 1492'); lo_gso(0)

# ---- cost on established flows: avg run time of the program per packet (kernel.bpf_stats_enabled) ----
def prog_stats():
    fd, e = obj_get(PIN + '/prog'); info = ctypes.create_string_buffer(232)
    bpf(15, struct.pack('<IIQ', fd, 232, ctypes.addressof(info))); os.close(fd)
    return struct.unpack_from('<QQ', info.raw, 192)
sysctl_w('kernel.bpf_stats_enabled', 1)
def bench(m, n=20000):
    mode(m); s = csock(80, timeout=5); req = http_req(A); s.sendall(req); s.recv(4096)
    t0, c0 = prog_stats(); w0 = time.perf_counter()
    for i in range(n): s.sendall(req); s.recv(4096)
    t1, c1 = prog_stats(); w = time.perf_counter() - w0; s.close()
    return (t1 - t0) / max(c1 - c0, 1), c1 - c0, w / n * 1e6
for rnd in range(2):
    for m in (0, 3):
        ns, cnt, us = bench(m); log('  bench mode %d: %.0f ns/run avg over %d runs on one established keep-alive flow; %.1f us/request wall' % (m, ns, cnt, us))
# latency of an allowed split hello vs mode 0
def lat(m, n=200):
    mode(m); v = []
    for i in range(n):
        t0 = time.perf_counter(); s = csock(443, timeout=3); s.sendall(chrome(A)); s.recv(100); v.append(time.perf_counter() - t0); s.close()
    return statistics.median(v) * 1e6
log('  allowed Chrome-shape split hello, connect->first reply byte median: mode0 %.0f us, mode3 %.0f us' % (lat(0), lat(3)))
lg.terminate(); srv.terminate()
summary()
