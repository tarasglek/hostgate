"""systemd helpers for the socket activation tests (sockact.py): real systemd 257 as PID 1 in the VM, units from /deploy, Caddy with idle_exit."""
from kt import *
import re

SD = '/etc/systemd/system'; DEP = '/deploy/socket-activation'; SVC = 'reverse-bin.service'; SOCK = 'reverse-bin.socket'
HOSTS = '/run/rb-allowlist/hosts'; STARTS = '/run/caddy-starts'
OKN = 'ok.test'; BADN = 'junk.test'
IDLE = '2s'

def rd(p): return open(p).read()
def wr(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, 'w').write(text)

def sc(*a, timeout=60):
    r = subprocess.run(('systemctl',) + a, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()

def show(unit, *props):
    rc, o = sc('show', unit, *['-p' + p for p in props])
    return dict(l.split('=', 1) for l in o.split('\n') if '=' in l)

def starts(): return len(rd(STARTS).split('\n')) - 1 if os.path.exists(STARTS) else 0

def caddyfile(idle=IDLE):
    return '''{
	admin off
	persist_config off
	skip_install_trust
	storage file_system /var/lib/caddy
	servers fd/3 {
		listener_wrappers {
			idle_exit %s
		}
	}
	servers fd/4 {
		listener_wrappers {
			idle_exit %s
			tls
		}
		packet_conn_wrappers {
			idle_exit
		}
	}
}
http:// {
	bind fd/3
	respond "http {host}"
}
https:// {
	bind fd/4 {
		protocols h1 h2
	}
	bind fdgram/5 {
		protocols h3
	}
	tls /tests/cert.pem /tests/key.pem
	respond "https {host} {http.request.proto}"
}
''' % (idle, idle)

def reset():
    """all test units stopped and removed, no link pin (maps stay pinned, like production), start counter empty."""
    sc('stop', SOCK, SVC, 'web.slice', 'other.service')
    for f in os.listdir(SD):
        if f.startswith(('reverse-bin.', 'web.slice', 'other.service', 'rb-allowlist.service.d', 'hostgate-log.service.d')):
            p = SD + '/' + f
            sh('rm -rf ' + p)
    for f in (PIN + '/link', STARTS, HOSTS): 
        if os.path.exists(f): os.unlink(f)
    sc('daemon-reload'); sc('reset-failed')

def install(socket='shipped', service='shipped', dropins=(), hosts=(OKN,), idle=IDLE, slice_=None):
    """socket/service: 'shipped' = the example unit, a string = its text, None = not installed. dropins: {path under SD: text}.
    The service always gets a drop-in that counts starts (one line per ExecStartPre run) and the test Caddyfile."""
    load_diag()
    sh('systemd-sysusers /deploy/sysusers-rb-allowlist.conf')
    wr('/etc/caddy/Caddyfile', caddyfile(idle)); os.makedirs('/var/lib/caddy', exist_ok=True)
    if hosts is not None:
        wr(HOSTS, ''.join(h + '\n' for h in hosts)); os.chmod(os.path.dirname(HOSTS), 0o755)
    for name, v in ((SOCK, socket), (SVC, service)):
        if v is not None: wr(SD + '/' + name, rd(DEP + '/' + name) if v == 'shipped' else v)
    wr(SD + '/reverse-bin.service.d/count.conf', "[Service]\nExecStartPre=/bin/sh -c 'echo >> %s'\n" % STARTS)
    for p, t in dropins: wr(SD + '/' + p, t)
    sc('daemon-reload')

def socket_no_attach(): return ''.join(l for l in rd(DEP + '/' + SOCK).splitlines(True) if not l.startswith('ExecStartPre='))
def socket_text(): return rd(DEP + '/' + SOCK)
def service_dropin_current():
    """the repo's drop-in for a Caddy-started reverse-bin.service (attach to the service cgroup at every start)"""
    return rd('/deploy/reverse-bin.service.d/hostgate.conf')

def start_socket():
    rc, o = sc('start', SOCK); return rc, o
def cg(unit, slice_='system.slice'): return '/sys/fs/cgroup/%s/%s' % (slice_, unit)

def snap():
    p = show(SVC, 'ActiveState', 'InvocationID', 'ExecMainStartTimestampMonotonic', 'MainPID')
    return dict(st=stats(), n=starts(), active=p.get('ActiveState'), inv=p.get('InvocationID', '')[:8], ems=p.get('ExecMainStartTimestampMonotonic'), pid=int(p.get('MainPID', 0)))

def wait_stat(base, key, n=1, timeout=3.0):
    """bounded wait until stats()[key] rose by n since base (the counter is the barrier: the packet was seen by the program). None on timeout."""
    end = time.time() + timeout
    while True:
        d = sdelta(base, stats())
        if d.get(key, 0) >= n: return d
        if time.time() > end: return None
        time.sleep(0.005)

def wait_exit(timeout=15.0):
    """wait on the process (pidfd) of the running service main process; return seconds waited, None if it never ran. The kernel wakes us at exit."""
    pid = int(show(SVC, 'MainPID').get('MainPID', 0))
    if not pid: return None
    fd = os.pidfd_open(pid); p = select.poll(); p.register(fd, select.POLLIN); t = time.time()
    r = p.poll(int(timeout * 1000)); os.close(fd)
    return time.time() - t if r else -1

# ---------- clients ----------
def hello(name): return mk.hello(mk.std_exts(name=name))
def payload(kind, name):
    return hello(name) if kind == 'tls' else http_req(name)
PORT = {'tls': 443, 'http': 80}

def talk(kind, name, split=None, wait=0.5, fam=4, data=None, hold=False):
    """connect to :443 (tls) or :80 (http), send the hello/request (split = bytes in the first segment), read for up to `wait` s.
    Returns (bytes received, socket or None). A dropped client sees nothing."""
    d = data if data is not None else payload(kind, name)
    s = csock(PORT[kind], fam, timeout=3)
    if split: s.sendall(d[:split]); time.sleep(0.05); s.sendall(d[split:])
    elif d: s.sendall(d)
    got = b''
    r, _, _ = select.select([s], [], [], wait)
    if r:
        try: got = s.recv(65536)
        except OSError: pass
    if hold: return got, s
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()
    return got, None

def curl(kind, name=OKN, proto='http1.1', timeout=10):
    """allowed request through real curl. kind http|https; returns dict(rc, code, ver, t, body)"""
    f = '%{http_code} %{http_version} %{time_total}'
    if kind == 'http': a = ['-H', 'Host: ' + name, 'http://127.0.0.1/']
    else:
        a = ['-k', '--resolve', '%s:443:127.0.0.1' % name, 'https://%s/' % name, {'http1.1': '--http1.1', 'h2': '--http2', 'h3': '--http3-only'}[proto]]
    r = subprocess.run(['curl', '-s', '-m', str(timeout), '-w', '\n' + f] + a, capture_output=True, text=True)
    body, _, tail = r.stdout.rpartition('\n'); t = tail.split()
    return dict(rc=r.returncode, code=t[0] if t else '', ver=t[1] if len(t) > 1 else '', t=float(t[2]) if len(t) > 2 else -1, body=body)

def hg_cgs():
    """cgroups (path below /sys/fs/cgroup) that bpftool cgroup tree shows with the hostgate program attached"""
    cur = None; out = []
    for l in sh('bpftool cgroup tree /sys/fs/cgroup 2>&1').split('\n'):
        if l.startswith('/'): cur = l.strip()[len('/sys/fs/cgroup'):] or '/'
        elif cur and l.split()[-1:] == ['hostgate']: out.append(cur)
    return out
def cgtree(): return 'hostgate attached to: ' + (', '.join(hg_cgs()) or 'nothing')

def load_diag():
    for m in ('inet_diag', 'tcp_diag', 'udp_diag'):
        fd = os.open('/usr/lib/hostgate-vm/%s.ko' % m, os.O_RDONLY)
        r = libc.syscall(313, fd, b'', 0); e = ctypes.get_errno(); os.close(fd)   # finit_module
        if r and e != 17: raise OSError(e, 'finit_module ' + m)

def diag(proto=6, states=1 << 10):
    """INET_DIAG dump of sockets (default TCP LISTEN): {(family, port): cgroup id of the socket (INET_DIAG_CGROUP_ID)}"""
    out = {}; s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4)
    for fam in (socket.AF_INET6, socket.AF_INET):
        req = struct.pack('=BBBBI', fam, proto, 0, 0, states) + bytes(48)
        s.send(struct.pack('=IHHII', 16 + len(req), 20, 0x301, 1, 0) + req)
        done = False
        while not done:
            buf = s.recv(65536); o = 0
            while o < len(buf):
                ln, ty = struct.unpack_from('=IH', buf, o)
                if ty == 3: done = True; break
                if ty == 2: raise OSError('diag error %r' % buf[o + 16:o + 20])
                port = struct.unpack_from('!H', buf, o + 16 + 4)[0]; a = o + 16 + 72
                while a < o + ln:
                    al, at = struct.unpack_from('=HH', buf, a)
                    if at == 21: out[(fam, port)] = struct.unpack_from('=Q', buf, a + 4)[0]
                    a += (al + 3) & ~3
                o += (ln + 3) & ~3
    s.close(); return out

def cgpath(cid):
    for d, _, _ in os.walk('/sys/fs/cgroup'):
        if os.stat(d).st_ino == cid: return d[len('/sys/fs/cgroup'):] or '/'
    return 'id %d (no such cgroup dir)' % cid

def listener_cg(port=443, proto=6):
    """cgroup (path) of the listener on `port`; proto 6 = TCP, 17 = UDP"""
    d = diag(proto, 1 << 10 if proto == 6 else 1 << 7); ids = {v for (f, p), v in d.items() if p == port}
    return ','.join(cgpath(i) for i in ids) or 'none'

def say(*a): print('NOTE', *a, flush=True)
def fmtd(d): return ' '.join('%s=%d' % kv for kv in sorted(d.items()) if kv[0] != 'pass_other') or '-'

def mode_get(): return struct.unpack('<I', Map.get('tcfg').idx_lookup(0, bytes(4)))[0]
def link_cg():
    """cgroup id the pinned link is attached to (0 = that cgroup is gone), None without a link pin"""
    if not os.path.exists(PIN + '/link'): return None
    m = re.search(r'cgroup_id (\d+)', sh('bpftool link show pinned %s/link 2>&1' % PIN)); return int(m.group(1)) if m else None
def ino(path):
    try: return os.stat(path).st_ino
    except OSError: return None
def mkpins(e=0, m=2):
    """create the pins (maps, prog) without attaching: what the first start of an attach-on-service setup would do"""
    return sh('hostgate-attach -A -o /usr/local/lib/hostgate/hostgate.bpf.o -p %s -e %d -m %d 2>&1 | tail -1' % (PIN, e, m)).strip()
def wait_starts(n, timeout=5.0):
    """bounded wait until Caddy has been started n times in total (an activation is asynchronous); False on timeout"""
    end = time.time() + timeout
    while starts() < n:
        if time.time() > end: return False
        time.sleep(0.005)
    return True
def hold_http(name=OKN):
    """keep-alive HTTP connection Caddy accepted and answered: Caddy stays up while it is open. Returns once the unit is fully active."""
    s = csock(80, 4, 5); s.sendall(http_req(name)); got = s.recv(4096)
    assert got.startswith(b'HTTP/1.1 200'), got
    sc('start', SVC)   # joins the running start job, returns when start-post is done
    return s
def info(label, b, a, extra=''):
    print('INFO %s: stats[%s] caddy starts+%d active=%s %s' % (label, fmtd(sdelta(b['st'], a['st'])), a['n'] - b['n'], a['active'], extra), flush=True)
