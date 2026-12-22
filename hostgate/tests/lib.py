"""Shared helpers for X3 tests (run inside the VM as root unless stated)."""
import os, sys, time, socket, struct, ctypes, subprocess, hashlib, ssl, threading, select, statistics, random
sys.path.insert(0, '/tests')
import mk

libc = ctypes.CDLL(None, use_errno=True)
SYS_bpf = 321
PIN = '/sys/fs/bpf/hostgate'
STAT_NAMES = ['pass_other', 'pass_syn', 'drop_empty', 'pass_ok', 'drop_name', 'drop_nosni', 'drop_notls',
              'drop_nothttp', 'pass_trunc', 'pass_nohost', 'pass_ok2', 'drop_ooo', 'drop_trunc', 'drop_flow', 'pass_ooo', 'drop_hold']
NCPU = 4

def bpf(cmd, attr, size=64):
    b = ctypes.create_string_buffer(attr, max(size, len(attr)))
    r = libc.syscall(SYS_bpf, cmd, b, len(b))
    return r, ctypes.get_errno(), b

def obj_get(path, flags=0):
    pb = ctypes.create_string_buffer(path.encode() + b'\0')
    r, e, _ = bpf(7, struct.pack('<QII', ctypes.addressof(pb), 0, flags))
    return r, e

def keyb(name):
    k = name.encode() if isinstance(name, str) else name
    return k.ljust(128, b'\0')

class Map:
    def __init__(self, fd, vsize=4): self.fd = fd; self.vsize = vsize
    @classmethod
    def get(cls, name, flags=0, vsize=4):
        fd, e = obj_get('%s/%s' % (PIN, name), flags)
        if fd < 0: raise OSError(e, os.strerror(e) + ' obj_get ' + name)
        return cls(fd, vsize)
    def _kv(self, key, val=None, flags=0):
        kb = ctypes.create_string_buffer(key, len(key)); vb = ctypes.create_string_buffer(val if val is not None else b'\0' * 8 * 64, 8 * 64)
        return kb, vb
    def update(self, name, val=1, flags=0):
        kb = ctypes.create_string_buffer(keyb(name), 128); vb = ctypes.create_string_buffer(struct.pack('<I', val), 4)
        r, e, _ = bpf(2, struct.pack('<IxxxxQQQ', self.fd, ctypes.addressof(kb), ctypes.addressof(vb), flags))
        return 0 if r == 0 else -e
    def delete(self, name):
        kb = ctypes.create_string_buffer(keyb(name), 128)
        r, e, _ = bpf(3, struct.pack('<IxxxxQ', self.fd, ctypes.addressof(kb)))
        return 0 if r == 0 else -e
    def lookup(self, name):
        kb = ctypes.create_string_buffer(keyb(name), 128); vb = ctypes.create_string_buffer(8)
        r, e, _ = bpf(1, struct.pack('<IxxxxQQQ', self.fd, ctypes.addressof(kb), ctypes.addressof(vb), 0))
        return struct.unpack('<I', vb.raw[:4])[0] if r == 0 else -e
    def keys(self):
        out = []; cur = None
        while True:
            nb = ctypes.create_string_buffer(128)
            kp = 0
            if cur is not None:
                kb = ctypes.create_string_buffer(cur, 128); kp = ctypes.addressof(kb)
            r, e, _ = bpf(4, struct.pack('<IxxxxQQ', self.fd, kp, ctypes.addressof(nb)))
            if r != 0: return out if e == 2 else (out, -e)
            cur = nb.raw; out.append(cur.split(b'\0')[0].decode())
    # arrays
    def idx_lookup(self, idx, vbytes):
        kb = ctypes.create_string_buffer(struct.pack('<I', idx), 4); vb = ctypes.create_string_buffer(len(vbytes))
        r, e, _ = bpf(1, struct.pack('<IxxxxQQQ', self.fd, ctypes.addressof(kb), ctypes.addressof(vb), 0))
        return vb.raw if r == 0 else None
    def idx_update(self, idx, val):
        kb = ctypes.create_string_buffer(struct.pack('<I', idx), 4); vb = ctypes.create_string_buffer(struct.pack('<I', val), 4)
        r, e, _ = bpf(2, struct.pack('<IxxxxQQQ', self.fd, ctypes.addressof(kb), ctypes.addressof(vb), 0))
        return 0 if r == 0 else -e

_stats = None
def stats():
    global _stats
    if _stats is None: _stats = Map.get('stats')
    d = {}
    for i, n in enumerate(STAT_NAMES):
        raw = _stats.idx_lookup(i, bytes(8 * 64))
        if raw is None: continue   # an older object without this counter
        d[n] = sum(struct.unpack('<%dQ' % 64, raw)[:64])
    return d

def sdelta(a, b): return {k: b[k] - a[k] for k in b if b[k] != a[k]}
def fmt_d(d): return ' '.join('%s=%d' % kv for kv in d.items()) or '-'

def set_enforce(v):
    m = Map.get('cfg'); return m.idx_update(0, v)

# ---------- sysctl / shell ----------
def sh(cmd, timeout=60):
    r = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode('latin1')
def sysctl_w(k, v):
    open('/proc/sys/' + k.replace('.', '/'), 'w').write(str(v))

# ---------- server ----------
def start_server(extra=''):
    os.makedirs('/run/hostgate', exist_ok=True)
    for f in ('acc80', 'acc443', 'req80', 'req443'):
        open('/run/hostgate/' + f, 'wb').close()
    p = subprocess.Popen(['sh', '-c', 'echo $$ > /sys/fs/cgroup/hostgate/cgroup.procs; exec python3 /tests/server.py ' + extra],
                         stdout=open('/run/hostgate/server.log', 'wb'), stderr=subprocess.STDOUT)
    for _ in range(100):
        if os.path.exists('/run/hostgate/ready'): break
        time.sleep(0.05)
    return p
def acc(port=None):
    if port: return os.stat('/run/hostgate/acc%d' % port).st_size
    return os.stat('/run/hostgate/acc80').st_size + os.stat('/run/hostgate/acc443').st_size
def reqs(port): return os.stat('/run/hostgate/req%d' % port).st_size

# ---------- clients ----------
def addr(fam): return ('127.0.0.1', '::1')[fam == 6]
def csock(port, fam=4, timeout=20, nodelay=True):
    s = socket.socket(socket.AF_INET if fam == 4 else socket.AF_INET6, socket.SOCK_STREAM)
    if nodelay: s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout); s.connect((addr(fam), port)); return s

def http_req(host, path='/', method='GET', hdrs=(), body=b'', ver='HTTP/1.1', hostline=None):
    return mk.http(method=method, path=path, host=host, headers=list(hdrs), version=ver, body=body, hostline=hostline)

def raw_try(port, segs, fam=4, gap=0.05, wait=0.4, recv_t=0.0):
    """send segs over a normal TCP client; return (accepted_delta, reply bytes)."""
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
            try:
                r = s.recv(65536)
            except socket.timeout: break
            except OSError: break
            if not r: break
            got += r
            if got: end = min(end, time.time() + 0.15)
    finally:
        s.close()
    time.sleep(0.05)
    return acc(port) - a0, got

def one_http(host, fam=4, body=b'', path='/', method=None):
    """full request/response on a fresh connection; returns (latency_s, response bytes) or (None, b'')."""
    m = method or ('POST' if body else 'GET')
    t = time.perf_counter()
    s = csock(80, fam, timeout=5)
    s.sendall(http_req(host, path, m, ['Content-Length: %d' % len(body)] if body else [], body))
    got = b''
    while b'\r\n\r\n' not in got or not got.endswith(b'\n'):
        r = s.recv(65536)
        if not r: break
        got += r
        if b'\r\n\r\n' in got:
            hd, _, bd = got.partition(b'\r\n\r\n')
            cl = int([l for l in hd.split(b'\r\n') if l.lower().startswith(b'content-length:')][0].split(b':')[1])
            if len(bd) >= cl: break
    dt = time.perf_counter() - t
    s.close()
    return dt, got

def names_set(names):
    m = Map.get('names')
    for n in names: m.update(n)
    return m

def log(*a):
    print(*a, flush=True)

import fcntl
def eth_set(cmd, val, dev=b'lo'):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    data = ctypes.create_string_buffer(struct.pack('<II', cmd, val))
    fcntl.ioctl(s, 0x8946, struct.pack('16sP', dev, ctypes.addressof(data)))
def lo_gso(on):
    """ETHTOOL_STSO(0x1f) / SGSO(0x24): with TSO/GSO on, loopback hands multi-MSS super-skbs to the receiver (no split)."""
    eth_set(0x1f, int(on)); eth_set(0x24, int(on))

# ---------- hostgate-log ----------
import json
EVLOG = '/run/hostgate/ev.log'
def start_log(pin=PIN):
    """start hostgate-log writing JSON lines to EVLOG; returns the Popen."""
    open(EVLOG, 'w').close()
    return subprocess.Popen(['sh', '-c', 'exec hostgate-log %s > %s 2>&1' % (pin, EVLOG)])
def events(): return [json.loads(l) for l in open(EVLOG).read().split('\n') if l.startswith('{')]
def wait_event(pred, timeout=5.0):
    """the reader prints asynchronously: wait (bounded) until an event matching pred has been printed; return all events, or None on timeout."""
    end = time.time() + timeout
    while True:
        e = events()
        if any(pred(x) for x in e): return e
        if time.time() > end: return None
        time.sleep(0.01)
