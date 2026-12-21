"""Test helpers for the hostgate-load-list / canary / matrix tests (run as root inside the VM)."""
from lib import *

RESULTS = []

def check(name, cond, detail=''):
    """print one PASS/FAIL line; vmrun.sh fails the run on any FAIL line."""
    RESULTS.append(bool(cond))
    print('%s %s%s' % ('PASS' if cond else 'FAIL', name, (' -- ' + str(detail)) if detail and not cond else (' (' + str(detail) + ')' if detail else '')), flush=True)

def summary():
    print('SUMMARY %d/%d passed' % (sum(RESULTS), len(RESULTS)), flush=True)

NAMES = '/run/hostgate/names'
def write_names(lines, raw=None):
    open(NAMES, 'wb').write(raw if raw is not None else ''.join(l + '\n' for l in lines).encode())

def load_list(args=None, user=None):
    """run hostgate-load-list; returns (rc, stdout+stderr)."""
    a = ['hostgate-load-list'] + (args if args is not None else [PIN + '/names', NAMES])
    kw = {}
    if user is not None: kw = dict(user=user, group=user, extra_groups=[])
    r = subprocess.run(a, capture_output=True, **kw)
    return r.returncode, (r.stdout + r.stderr).decode()

def keys(): 
    k = Map.get('names').keys()
    return set(k) if isinstance(k, list) else k

def enforce():
    return struct.unpack('<I', Map.get('cfg').idx_lookup(0, bytes(4)))[0]

def load_prog(enf=0):
    out = sh('hostgate-attach -o /tests/hostgate.bpf.o -c /sys/fs/cgroup/hostgate -e %d 2>&1 | tail -3' % enf)
    return out

def raw_try(port, segs, fam=4, gap=0.05, wait=0.4, rst=True):
    """send segs over a plain TCP client; return (accepted_delta, reply bytes).
    rst=True closes with RST (SO_LINGER 0): a denied client must not stay behind retransmitting its first segment,
    which would be accepted later if its name is added to the list (that is a feature, tested separately)."""
    a0 = acc(port)
    s = csock(port, fam, timeout=2)
    got = b''
    try:
        for i, d in enumerate(segs):
            if i: time.sleep(gap)
            s.sendall(d)
        end = time.time() + wait
        while time.time() < end:
            s.settimeout(max(0.01, end - time.time()))
            try: r = s.recv(65536)
            except (socket.timeout, OSError): break
            if not r: break
            got += r
            end = min(end, time.time() + 0.15)
    finally:
        if rst: s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        s.close()
    time.sleep(0.05)
    return acc(port) - a0, got
