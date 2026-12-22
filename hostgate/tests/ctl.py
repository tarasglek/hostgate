"""hostgate-ctl mode/log setters, hostgate-attach -m/-l and its refusal of an incompatible pin, shadow mode (nothing dropped, would-drop event),
and the hostgate-log JSON line."""
from kt import *
import re, json
log('kernel', os.uname().release)
S = 'example.test'; A = 'app1.' + S; U = 'unknown.' + S
ATT = 'hostgate-attach -o /tests/hostgate.bpf.o -c /sys/fs/cgroup/hostgate'
def ctl(*a):
    r = subprocess.run(['hostgate-ctl', PIN] + list(a), capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode()
def attach(*a):
    r = subprocess.run((ATT + ' ' + ' '.join(a)).split(), capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode()
def tcfg(): m = Map.get('tcfg'); return tuple(struct.unpack('<I', m.idx_lookup(i, bytes(4)))[0] for i in (0, 1))
TRUNC = 0x5df08100

# ---------- attach: defaults and -m / -l ----------
# intent: with no -m/-l the program is attached in shadow mode (1) with the trunc mask, so a bare hostgate-attach is useful
rc, out = attach('-e 0'); check('attach without -m/-l: ok', rc == 0, out)
check('attach defaults: mode 1, mask 0x5df08100 (stage-0 pass_trunc, n:drop_name; stage-1 drop_name..drop_nothttp, pass_trunc, pass_ok2, drop_ooo, drop_trunc, pass_ooo), enforce 0', tcfg() == (1, TRUNC) and enforce() == 0, (tcfg(), enforce()))
# intent: -m/-l are written exactly as given; named lists and numbers both work
rc, out = attach('-e 0 -m 3 -l all'); check('attach -m 3 -l all', rc == 0 and tcfg() == (3, 0x7fffffff), (rc, tcfg(), out))
rc, out = attach('-e 0 -m 0 -l none'); check('attach -m 0 -l none', rc == 0 and tcfg() == (0, 0), (rc, tcfg(), out))
rc, out = attach('-e 0 -m 2 -l pass_trunc,drop_name'); check('attach -m 2 -l pass_trunc,drop_name', rc == 0 and tcfg() == (2, 0x110), (rc, tcfg(), out))
rc, out = attach('-e 0 -m 4'); check('attach -m 4 (hold): accepted, tcfg[0] = 4, the held map pinned', rc == 0 and tcfg()[0] == 4 and os.path.exists(PIN + '/held'), (rc, tcfg(), out))
rc, out = attach('-e 0 -l 0x30'); check('attach -l 0x30, no -m: mode back to the default 1 (attach always writes)', rc == 0 and tcfg() == (1, 0x30), (rc, tcfg(), out))
# intent: a bad option is a usage error (rc 2) that changes nothing
before = tcfg()
for bad in ('-m 5', '-m x', '-l bogus', '-l 0x80000000', '-l f:bogus', '-l f:', '-l ""'):
    rc, out = attach('-e 0 ' + bad); check('attach %s: usage error, tcfg unchanged' % bad, rc == 2 and tcfg() == before, (rc, tcfg(), out))

# ---------- ctl: mode, log, stat ----------
# intent: the setters write tcfg and stat reports it; a bad argument is rc 2 and changes nothing
for m in (0, 1, 2, 3, 4):
    rc, out = ctl('mode', str(m)); check('ctl mode %d' % m, rc == 0 and tcfg()[0] == m and out == 'mode %d\n' % m, (rc, tcfg(), out))
for arg in ('5', '-1', 'x', '12', '44', ''):
    t0 = tcfg(); rc, out = ctl('mode', arg); check("ctl mode '%s': rc 2, unchanged" % arg, rc == 2 and tcfg() == t0, (rc, out))
for arg, want in (('all', 0x7fffffff), ('n:drop_name', 0x8000), ('0x8000', 0x8000), ('drop_name,n:drop_name', 0x8010), ('none', 0), ('trunc', TRUNC), ('0x10', 0x10), ('272', 0x110), ('drop_name,pass_trunc', 0x110),
                  ('drop_name|pass_ok2', 0x410), ('pass_trunc,0x1', 0x101), ('pass_other,drop_flow', 0x2001),
                  ('f:drop_name', 0x100000), ('drop_name,f:drop_name', 0x100010), ('f:pass_other|f:drop_flow', 0x20010000), ('f:pass_trunc,pass_trunc', 0x1000100)):
    rc, out = ctl('log', arg); check('ctl log %s -> 0x%x' % (arg, want), rc == 0 and tcfg()[1] == want and out == 'log 0x%x\n' % want, (rc, tcfg(), out))
for arg in ('bogus', 'drop_name,bogus', 'n:pass_ok', 'n:f:drop_name', 'f:n:drop_name', 'n:', '0x80000000', 'f:bogus', 'f:', 'F:drop_name', 'f:f:drop_name', '', ','):
    t0 = tcfg(); rc, out = ctl('log', arg); check("ctl log '%s': rc 2, unchanged" % arg, rc == 2 and tcfg() == t0, (rc, out))
ctl('mode', '2'); ctl('log', 'trunc'); rc, out = ctl('enforce', '1')
check('ctl enforce still works and leaves mode and mask alone', rc == 0 and enforce() == 1 and tcfg() == (2, TRUNC), (rc, enforce(), tcfg()))
rc, out = ctl('stat'); L = out.strip().split('\n')
check('ctl stat prints all 16 counters (the last is drop_hold) then enforce, mode, log', rc == 0 and [l.split()[0] for l in L[:16]] == STAT_NAMES and STAT_NAMES[-1] == 'drop_hold' and L[16:] == ['enforce 1', 'mode 2', 'log 0x5df08100 pass_trunc,n:drop_name,f:drop_name,f:drop_nosni,f:drop_notls,f:drop_nothttp,f:pass_trunc,f:pass_ok2,f:drop_ooo,f:drop_trunc,f:pass_ooo'], out)
rc, out = ctl('enforce', '0'); ctl('mode', '1')

# ---------- load-list must not touch mode or mask ----------
# intent: hostgate-load-list sets enforce=1 only; the reverse-bin drop-in relies on mode and mask surviving it
write_names([A]); ctl('mode', '3'); ctl('log', 'all'); rc, out = load_list()
check('hostgate-load-list sets enforce=1 and leaves mode 3 / mask all', rc == 0 and enforce() == 1 and tcfg() == (3, 0x7fffffff), (rc, enforce(), tcfg(), out))

# ---------- attach refuses an incompatible pin ----------
# intent: a pin of another shape (here: the old 10-entry stats map) makes attach fail loudly, naming the pin, before it changes anything;
# the allowlist (names, cfg) survives; after removing that pin attach works again
names_before = keys()
tcfg_before = tcfg()
os.unlink(PIN + '/stats')    # bpffs cannot rename; attach re-creates the pin below
attr = struct.pack('<IIIII', 6, 4, 8, 10, 0)          # BPF_MAP_TYPE_PERCPU_ARRAY, key 4, value 8, 10 entries (the old stats map)
r, e, _ = bpf(0, attr); check('setup: create an old-shaped stats map', r >= 0, e)
pb = ctypes.create_string_buffer((PIN + '/stats').encode() + b'\0')
r2, e2, _ = bpf(6, struct.pack('<QI', ctypes.addressof(pb), r)); check('setup: pin it as stats', r2 == 0, e2)
ctl('mode', '0')
rc, out = attach('-e 0 -m 3')
check('attach with an incompatible stats pin: rc 1, message names the pin and says incompatible', rc == 1 and PIN + '/stats' in out and 'incompatible' in out and 'rm ' + PIN + '/stats' in out, (rc, out[-300:]))
check('refused attach changed nothing: names, enforce, mode', keys() == names_before and enforce() == 1 and tcfg()[0] == 0, (enforce(), tcfg()))
os.unlink(PIN + '/stats')
rc, out = attach('-e 0 -m 3'); check('attach works again after the pin is removed, and re-creates it', rc == 0 and tcfg()[0] == 3 and os.path.exists(PIN + '/stats'), (rc, out[-200:]))
import lib; lib._stats = None   # lib.stats() caches the stats map fd: re-open the new pin
# intent: a missing pin is not an incompatibility (first install, or the upgrade after rm)
os.unlink(PIN + '/scratch'); rc, out = attach('-e 0 -m 1'); check('attach re-creates a removed pin (scratch)', rc == 0 and os.path.exists(PIN + '/scratch'), (rc, out[-200:]))
check('names survived the attach runs', keys() == names_before)

# ---------- hostgate-log: errors ----------
# intent: the reader exits non-zero with a message when it cannot open the ring buffer (systemd restarts it)
r = subprocess.run(['hostgate-log', '/run/hostgate/nonexistent'], capture_output=True, timeout=10)
check('hostgate-log without a pinned events map: rc 1 and a message', r.returncode == 1 and b'events' in r.stderr, (r.returncode, r.stderr[:100]))

# ---------- shadow mode: nothing dropped, would-drop event, JSON line ----------
sh('ip link set lo mtu 1492'); lo_gso(0)
srv = start_server()
rc, out = attach('-e 0 -m 1 -l trunc'); write_names([A]); rc, out2 = load_list()
check('setup: shadow mode, enforce 1, log trunc', rc == 0 and enforce() == 1 and tcfg() == (1, TRUNC), (rc, tcfg(), out2))
lg = start_log()
pq = mk.ext(51, mk.u16(1216 + 32 + 8) + b'\x11\xec' + mk.u16(1216) + os.urandom(1216) + b'\x00\x1d' + mk.u16(32) + os.urandom(32))
def chrome(name): return mk.hello([pq, mk.ext(21, bytes(300)), mk.sni_ext(name)])
def conn(segs, port=443, wait=0.8):
    """send segs on one connection, keep it open until the reply is read; return (reply, local port, stats delta)."""
    s0 = stats(); s = csock(port, timeout=2); lp = s.getsockname()[1]; got = b''
    for i, d in enumerate(segs):
        if i: time.sleep(0.05)
        s.sendall(d)
    s.settimeout(wait)
    try: got = s.recv(65536)
    except (socket.timeout, OSError): pass
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()
    return got, lp, sdelta(s0, stats())
# intent: mode 1 drops nothing: a Chrome-shape hello with an unknown SNI in segment 2 is still served, counted as drop_name, and logged as a would-drop
got, lp, sd = conn([chrome(U)])
check('shadow: unknown name in the 2nd segment is served (nothing dropped)', len(got) > 0 and sd.get('drop_name') == 1 and sd.get('pass_trunc') == 1 and not sd.get('drop_flow'), (got[:10], fmt_d(sd)))
ev = wait_event(lambda x: x['verdict'] == 'drop_name' and x['sport'] == lp)
check('shadow: would-drop event arrived', ev is not None)
d = [x for x in ev if x['verdict'] == 'drop_name' and x['sport'] == lp][0] if ev else {}
# intent: the JSON line has the Caddy join key (src+sport), the verdict, stage 1, the segment count and the reassembled bytes with the name
check('hostgate-log JSON: src, sport (client local port), dport, verdict, stage, segs, hex', d.get('src') == '127.0.0.1' and d.get('sport') == lp and d.get('dport') == 443 and d.get('stage') == 1
      and d.get('segs') == 2 and U.encode().hex() in d.get('hex', '') and d.get('hex', '').startswith('160301') and d.get('len') == len(d.get('hex', '')) // 2 and d.get('rec') == len(chrome(U)) - 5, {k: v for k, v in d.items() if k != 'hex'})
p0 = [x for x in ev if x['verdict'] == 'pass_trunc' and x['sport'] == lp] if ev else []
check('hostgate-log JSON: the stage-0 pass_trunc event of the same flow (first segment only)', len(p0) == 1 and p0[0]['stage'] == 0 and p0[0]['segs'] == 1 and p0[0]['plen'] == 1440 and p0[0]['len'] == 1440, p0 and {k: v for k, v in p0[0].items() if k != 'hex'})
# intent: under the default mask `trunc` a stage-0 (listener) drop_name is logged name-only (n:drop_name): src, sport, dport, the parsed name,
# len 0 and no hex (bots cause ~30k/day; the full hello stays opt-in). A follow-up drop_name keeps its full event.
def ev0(lp0): return wait_event(lambda x: x['sport'] == lp0 and x['stage'] == 0)
def only(lp0): return [x for x in events() if x['sport'] == lp0]
got0, lp0, sd0 = conn([mk.hello([mk.sni_ext(U)])]); ev = ev0(lp0); e0 = only(lp0)
check('trunc mask: listener drop_name dropped, one name-only event (TLS): name, len 0, no hex', got0 == b'' and sd0.get('drop_name', 0) >= 1 and ev is not None and len(e0) >= 1
      and all(x['verdict'] == 'drop_name' and x['stage'] == 0 and x['name'] == U and x['len'] == 0 and 'hex' not in x and 'rec' not in x and x['dport'] == 443 and x['src'] == '127.0.0.1' for x in e0), e0)
log('  name-only event: %s (%d bytes + newline)' % (json.dumps(e0[0], separators=(',', ':')) if e0 else '-', len(json.dumps(e0[0], separators=(',', ':'))) if e0 else 0))
got0, lp0, sd0 = conn([http_req(U)], port=80); ev = ev0(lp0); e0 = only(lp0)
check('trunc mask: listener drop_name on port 80: name-only event with the Host', got0 == b'' and ev is not None and len(e0) >= 1
      and all(x['verdict'] == 'drop_name' and x['name'] == U and x['len'] == 0 and 'hex' not in x and x['dport'] == 80 for x in e0), e0)
got, lp, sd = conn([chrome(U)]); ev = wait_event(lambda x: x['verdict'] == 'drop_name' and x['sport'] == lp and x['stage'] == 1)
check('trunc mask: follow-up drop_name keeps the full event (hex, no name)', ev is not None and all('name' not in x and U.encode().hex() in x['hex'] for x in only(lp) if x['stage'] == 1), only(lp))
# intent: a name the parser rejects (too long) gives an empty name, never the name of an earlier packet; odd bytes in an SNI are JSON-escaped
got0, lp0, sd0 = conn([mk.hello([mk.sni_ext('a' * 200 + '.' + S)])]); ev = ev0(lp0); e0 = only(lp0)
check('name-only event for an over-long SNI: name "" (not the previous name)', ev is not None and e0 and all(x['name'] == '' for x in e0), e0)
odd = b'q"\\x\x01\x7f\xff.' + S.encode()
got0, lp0, sd0 = conn([mk.hello([mk.sni_ext(odd)])]); ev = ev0(lp0); e0 = only(lp0)
check('name-only event escapes odd SNI bytes as valid JSON (each byte one code point)', ev is not None and e0 and all(x['name'].encode('latin-1') == odd for x in e0), e0)
# intent: allowed names and other listener verdicts are not logged by n:drop_name
got0, lp0, sd0 = conn([mk.hello([mk.sni_ext(A)])]); got1, lp1, sd1 = conn([mk.hello(mk.std_exts())])
got, lp, sd = conn([chrome(U)]); ev = wait_event(lambda x: x['verdict'] == 'drop_name' and x['sport'] == lp and x['stage'] == 1)
check('trunc mask: listener pass_ok and drop_nosni not logged', len(got0) > 0 and sd1.get('drop_nosni', 0) >= 1 and ev is not None and not only(lp0) and not only(lp1), (only(lp0), only(lp1)))
# intent: adding the stage-0 name to the mask (NAME, not f:NAME) turns the full listener drop_name events on, with hex and without a name;
# with both bits the full event wins (one event, not two)
ctl('log', 'drop_name'); got0, lp0, sd0 = conn([mk.hello([mk.sni_ext(U)])]); ev = wait_event(lambda x: x['verdict'] == 'drop_name' and x['sport'] == lp0 and x['stage'] == 0)
check('log drop_name: listener drop_name logged at stage 0 with hex, no name', ev is not None and all(U.encode().hex() in x['hex'] and 'name' not in x for x in only(lp0)), only(lp0))
ctl('log', 'drop_name,n:drop_name'); got0, lp0, sd0 = conn([mk.hello([mk.sni_ext(U)])]); got, lp, sd = conn([mk.hello([mk.sni_ext(U)])])
ev = wait_event(lambda x: x['sport'] == lp and x['stage'] == 0)
check('log drop_name,n:drop_name: full events only', ev is not None and only(lp0) and all('hex' in x and 'name' not in x for x in only(lp0) + only(lp)), only(lp0))
ctl('log', 'f:drop_name'); got0, lp0, sd0 = conn([mk.hello([mk.sni_ext(U)])]); got, lp, sd = conn([chrome(U)]); ev = wait_event(lambda x: x['verdict'] == 'drop_name' and x['sport'] == lp and x['stage'] == 1)
check('log f:drop_name: follow-up logged, listener not', ev is not None and not only(lp0))
ctl('log', 'trunc')
# intent: an allowed split hello is judged pass_ok2 and logged; a split request with an unknown Host is served in shadow mode and logged
got, lp, sd = conn([chrome(A)]); ev = wait_event(lambda x: x['verdict'] == 'pass_ok2' and x['sport'] == lp)
check('shadow: allowed split hello served, pass_ok2 event', len(got) > 0 and sd.get('pass_ok2') == 1 and ev is not None, fmt_d(sd))
r0 = reqs(80); got, lp, sd = conn([b'GET / HTTP/1.1\r\n', b'Host: ' + U.encode() + b'\r\n\r\n'], port=80); ev = wait_event(lambda x: x['verdict'] == 'drop_name' and x['sport'] == lp and x['dport'] == 80)
check('shadow: split request with an unknown Host is served, drop_name event on port 80 (no rec/hs fields)', got.startswith(b'HTTP/1.1 200') and reqs(80) > r0 and ev is not None and all('rec' not in x for x in ev if x['dport'] == 80), (got[:20], fmt_d(sd)))
# intent: mask none stops the events (the counters still count)
ctl('log', 'none'); n0 = len(events()); got, lp, sd = conn([chrome(U)])
check('log none: no new event, counters still count', sd.get('drop_name') == 1 and len(events()) == n0, (n0, len(events())))
# intent: mode 2 on the same flow shape drops it: unknown name never completes
ctl('log', 'drop_name'); ctl('mode', '2'); got, lp, sd = conn([chrome(U)], wait=0.8)
check('mode 2: the same hello is dropped (no reply), drop_name counted', got == b'' and sd.get('drop_name') == 1, (got[:10], fmt_d(sd)))
lg.terminate(); srv.terminate()
summary()
