"""hostgate-load-list and hostgate-canary tests. Every check states its intent; no sleeps are used to hide races."""
from kt import *
import resource
log('kernel', os.uname().release)
srv = start_server()
log(load_prog(0))
check('precondition: map empty, enforce=0 after hostgate-attach -e 0', keys() == set() and enforce() == 0)

def K(*names): return {n for n in names}

# --- add: a fresh list is written key-for-key
write_names(['a.test', 'b.test', 'c.test'])
rc, out = load_list()
check('add: rc 0, keys == file', rc == 0 and keys() == K('a.test', 'b.test', 'c.test'), (rc, out, keys()))
check('add: summary line says +3 -0', '+3 -0' in out, out)
# --- enforce flip: hostgate-load-list is what turns enforcement on (hostgate-attach started with 0)
check('enforce flips 0->1 after sync', enforce() == 1)

# --- delete: names missing from the file leave the map; the kept one stays
write_names(['b.test'])
rc, out = load_list()
check('delete: map == {b.test}, summary -2 =1', rc == 0 and keys() == K('b.test') and '+0 -2 =1' in out, (rc, out, keys()))

# --- add and delete in a single run
write_names(['b.test', 'd.test'])
rc, out = load_list()
check('add+delete in one run', rc == 0 and keys() == K('b.test', 'd.test') and '+1 -0' in out, (out, keys()))
write_names(['d.test', 'e.test'])
rc, out = load_list()
check('replace one name: +1 -1', keys() == K('d.test', 'e.test') and '+1 -1 =1' in out, (out, keys()))

# --- idempotent second run: nothing changes, still exit 0, enforce stays 1
rc, out = load_list()
check('idempotent: +0 -0, same keys, rc 0', rc == 0 and '+0 -0' in out and keys() == K('d.test', 'e.test'), out)
check('idempotent: enforce still 1', enforce() == 1)

# --- empty file = valid empty list (an empty apps dir): map is emptied
write_names([])
rc, out = load_list()
check('empty file: map emptied, rc 0', rc == 0 and keys() == set() and enforce() == 1, (rc, out, keys()))

# --- duplicates in the file are harmless
write_names(['x.test', 'x.test', 'y.test'])
rc, out = load_list()
check('duplicate lines collapse', rc == 0 and keys() == K('x.test', 'y.test'), (out, keys()))

# --- key layout == hostgate.bpf.c: lookups by NUL-padded 128-byte key hit, longest legal name (127) works, 128 is rejected
lab = 'a' * 63
n127 = lab + '.' + lab + '.' + 'b' * 61   # 63+1+63+1+61 = 189? shorten below
n127 = ('a' * 63) + '.' + ('b' * 63)       # 127 bytes
assert len(n127) == 127
write_names(['x.test', n127])
rc, out = load_list()
check('127-byte name accepted and keyed NUL-padded', rc == 0 and Map.get('names').lookup(n127) == 1, (rc, out))
n128 = ('a' * 63) + '.' + ('b' * 64)
before = keys()
write_names(['x.test', n128])
rc, out = load_list()
check('128-byte name rejected (rc 1), map unchanged', rc == 1 and keys() == before, (rc, out))

# --- invalid input: exit 1 BEFORE any map change, enforce untouched; bad line last, valid lines before it
good = ['g1.test', 'g2.test']
write_names(['x.test']); load_list()
Map.get('cfg').idx_update(0, 0)
base = keys()
bad = {
    'uppercase': 'Upper.test', 'trailing dot': 'a.test.', 'empty line': '', 'space': 'a b.test', 'underscore': 'a_b.test',
    'leading hyphen': '-a.test', 'hyphen before dot': 'a-.test', 'empty label': 'a..test', 'leading dot': '.a.test',
    'nul byte': 'a\0b.test', 'CR': 'a.test\r', 'wildcard': '*.a.test', 'non-ascii': 'é.test', 'ip literal v6': '[::1]',
}
for why, line in bad.items():
    write_names(None, raw=(''.join(g + '\n' for g in good) + line + '\n').encode('utf8'))
    rc, out = load_list()
    check('invalid (%s): rc 1, map unchanged, enforce unchanged' % why, rc == 1 and keys() == base and enforce() == 0, (rc, out.strip(), keys()))
write_names(None, raw=b'g1.test\ng2.test')   # a torn write: no final LF
rc, out = load_list()
check('invalid (no final LF): rc 1, map unchanged', rc == 1 and keys() == base and enforce() == 0, (rc, out.strip()))
rc, out = load_list([PIN + '/names', '/run/hostgate/does-not-exist'])
check('missing names file: rc 1, map unchanged', rc == 1 and keys() == base and enforce() == 0, (rc, out.strip()))
rc, out = load_list([PIN + '/stats', NAMES]); write_names(['g1.test'])
rc, out = load_list([PIN + '/stats', NAMES])
check('wrong map (stats pin, no sibling layout match): rc 1, enforce unchanged', rc == 1 and enforce() == 0, (rc, out.strip()))
rc, out = load_list(['onlyone'])
check('usage error: rc 2', rc == 2, (rc, out.strip()))
Map.get('cfg').idx_update(0, 0)

# --- pindir form == names-map form
write_names(['p.test'])
rc, out = load_list([PIN, NAMES])
check('pindir argument works like names-map argument', rc == 0 and keys() == K('p.test') and enforce() == 1, (rc, out))

# --- 1000 names, iterate/add/delete at scale (+ idempotent rerun, then drop to 10)
big = sorted('app%04d.example.test' % i for i in range(1000))
write_names(big)
t = time.monotonic(); rc, out = load_list(); dt = time.monotonic() - t
check('1000 names: rc 0, all present, nothing extra', rc == 0 and keys() == set(big), (rc, out, dt))
log('  1000 names add took %.3fs' % dt)
rc, out = load_list()
check('1000 names: idempotent rerun +0 -0', rc == 0 and '+0 -0 =1000' in out, out)
write_names(big[:10])
rc, out = load_list()
check('1000 -> 10 names: 990 deleted', rc == 0 and keys() == set(big[:10]) and '-990' in out, out)

# --- hammer: lookups of unchanged names while hostgate-load-list adds then deletes (never a miss)
stable = ['stable%03d.test' % i for i in range(500)]
a_set = ['churn-a%03d.test' % i for i in range(300)]
b_set = ['churn-b%03d.test' % i for i in range(300)]
write_names(stable + a_set); load_list()
stop = threading.Event(); misses = []; looks = [0]
m = Map.get('names')
def hammer():
    while not stop.is_set():
        for n in stable:
            looks[0] += 1
            if m.lookup(n) != 1: misses.append(n)
th = threading.Thread(target=hammer); th.start()
for i in range(40):
    write_names(stable + (b_set if i % 2 == 0 else a_set))
    rc, out = load_list()
    if rc: misses.append('rc=%d %s' % (rc, out))
stop.set(); th.join()
check('hammer: 40 add-then-delete syncs, no unchanged name ever missing', not misses and looks[0] > 5000, (len(misses), misses[:3], looks[0]))
log('  hammer lookups: %d' % looks[0])

# control: the same hammer must catch a naive "clear then refill" sync, else the hammer above proves nothing
stop = threading.Event(); misses = []
def naive():
    while not stop.is_set():
        for n in a_set + stable: m.delete(n)
        for n in stable: m.update(n)
th = threading.Thread(target=hammer); tn = threading.Thread(target=naive)
th.start(); tn.start(); time.sleep(0.5); stop.set(); th.join(); tn.join()
check('hammer control: naive delete-all-then-add IS detected', len(misses) > 0, len(misses))
write_names(stable); load_list()

# --- capacity: 4096 fits; 4097 rejected up front; disjoint 4096 -> 4096 swap needs delete-first (union > max_entries)
A = ['a%04d.test' % i for i in range(4096)]; B = ['b%04d.test' % i for i in range(4096)]
write_names(A); rc, out = load_list()
check('4096 names (map capacity) accepted', rc == 0 and len(keys()) == 4096, (rc, out))
write_names(B); rc, out = load_list()
check('disjoint 4096 -> 4096 swap succeeds (union exceeds capacity)', rc == 0 and keys() == set(B), (rc, out, len(keys())))
write_names(B + ['extra.test']); rc, out = load_list()
check('4097 names rejected, map unchanged', rc == 1 and keys() == set(B), (rc, out))
write_names(['allowed.test']); load_list()

# --- end to end: hostgate-load-list output is what the kernel program reads (key layout, lowercase, enforce)
write_names(['allowed.test']); Map.get('cfg').idx_update(0, 0)
a0 = acc(80); raw_try(80, [http_req('denied.test')], wait=0.5)
check('e2e enforce=0: unknown Host still reaches accept()', acc(80) - a0 == 1, acc(80) - a0)
rc, out = load_list()
a0 = acc(80); raw_try(80, [http_req('denied.test')], wait=0.8)
check('e2e after hostgate-load-list: unknown Host never accepted', acc(80) - a0 == 0)
dt, got = one_http('ALLOWED.test')
check('e2e after hostgate-load-list: allowed name (uppercase Host) is served', got.startswith(b'HTTP/1.1 200'), got[:40])

# --- unprivileged: map ops through pins owned by an unprivileged uid with unprivileged_bpf_disabled=2
sysctl_w('kernel.unprivileged_bpf_disabled', 2)
UID = 65534
def as_uid(fn, uid):
    """run fn() in a forked child that dropped to uid/gid with no groups (caps vanish with root); returns its stdout."""
    rd, wr = os.pipe(); pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([]); os.setresgid(uid, uid, uid); os.setresuid(uid, uid, uid)
            os.write(wr, str(fn()).encode())
        finally:
            os._exit(0)
    os.close(wr); out = os.read(rd, 4096).decode(); os.waitpid(pid, 0); return out
def try_map_create():
    r, e, _ = bpf(0, struct.pack('<IIIIII', 2, 4, 4, 1, 0, 0))
    return 'map_create rc=%d %s' % (r, os.strerror(e) if r < 0 else '')
caps = as_uid(lambda: [l for l in open('/proc/self/status') if l.startswith('CapEff')][0].strip(), UID)
check('unpriv child really has no capabilities', caps.endswith('0000000000000000'), caps)
r = as_uid(try_map_create, UID)
check('unpriv control: BPF_MAP_CREATE is refused for the uid (sysctl=2 in effect)', 'Operation not permitted' in r, r)
write_names(['u1.test', 'u2.test'])
rc, out = load_list(user=UID)
check('unpriv before chown: hostgate-load-list fails (pins are root-only), map unchanged', rc == 1 and keys() == {'allowed.test'}, (rc, out.strip()))
os.chown(PIN + '/names', UID, UID); os.chown(PIN + '/cfg', UID, UID)
Map.get('cfg').idx_update(0, 0)
rc, out = load_list(user=UID)
check('unpriv after chown of names+cfg pins: add works and enforce=1', rc == 0 and keys() == {'u1.test', 'u2.test'} and enforce() == 1, (rc, out.strip(), keys()))
write_names(['u2.test'])
rc, out = load_list(user=UID)
check('unpriv: delete works', rc == 0 and keys() == {'u2.test'}, (rc, out.strip()))
os.chown(PIN + '/names', 0, 0); os.chown(PIN + '/cfg', 0, 0)
sysctl_w('kernel.unprivileged_bpf_disabled', 0)
write_names(['allowed.test']); load_list()

# --- canary
def canary(args=()):
    t = time.monotonic(); r = subprocess.run(['hostgate-canary'] + list(args), capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode().strip(), time.monotonic() - t
a0 = acc(80)
rc, out, dt = canary()
check('canary pass: prog attached + enforce=1 -> rc 0 within 2 s, no accept()', rc == 0 and dt < 2.0 and acc(80) == a0, (rc, out, '%.2fs' % dt, acc(80) - a0))
check('canary waits the full 1 s before passing', dt >= 0.95, dt)
Map.get('cfg').idx_update(0, 0)
rc, out, dt = canary()
check('canary fail: enforce=0 (counts but passes) -> rc 1', rc == 1 and 'FAIL' in out, (rc, out))
Map.get('cfg').idx_update(0, 1)
rc, out, dt = canary(['[::1]:80'])
check('canary pass over IPv6 [::1]:80', rc == 0, (rc, out))
os.unlink(PIN + '/link')
rc, out, dt = canary()
check('canary fail: link pin removed (prog detached) -> rc 1, answered quickly', rc == 1 and dt < 0.9 and 'FAIL' in out, (rc, out, '%.2fs' % dt))
rc, out, dt = canary(['127.0.0.1:81'])
check('canary fail: nothing listening (refused) -> rc 1, cannot verify', rc == 1 and 'refused' in out.lower(), (rc, out))
rc, out, dt = canary(['nonsense'])
check('canary usage error -> rc 2', rc == 2, (rc, out))
log(load_prog(1))
rc, out, dt = canary()
check('canary pass again after reattach with enforce=1', rc == 0, (rc, out))
srv.terminate()
summary()
