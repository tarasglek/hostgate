"""Mode 4, junk senders: a source that asked for a denied name within the last hour loses the fail-open exception of a held first segment (its retransmit
stays dropped). Everything else must be as for any other client. Private and loopback sources never lose it.
Real sockets on lo, public documentation addresses as sources. An undecided segment is a request line without a Host; the kernel retransmits it by itself."""
from kt import *
FIX = '/tests/fixtures/'
ALLOWED = b'allowed0001.example.test'; DENIED = b'denied00001.example.test'
LATE = bytes.fromhex(open(FIX + 'chrome159-tls-late.hex').read().strip())   # name in segment 2
DST = {4: '198.51.100.1', 6: '2001:db8:1::1'}
V4 = ['198.51.100.%d' % i for i in range(1, 30)] + ['192.168.77.5']
V6 = ['2001:db8:1::1', '2001:db8:2::a', '2001:db8:2::b', '2001:db8:3::a', 'fd00:77::5']
HTTP1 = b'GET / HTTP/1.1\r\n'
srv = start_server()
sysctl_w('net.ipv4.tcp_timestamps', 0)
for a in V4: sh('ip addr add %s/32 dev lo' % a)
for a in V6: sh('ip -6 addr add %s/128 dev lo nodad' % a)
sh('ip link set lo mtu 1492'); lo_gso(0)
log(load_prog(0)); write_names([ALLOWED.decode()]); rc, out = load_list(); check('setup', rc == 0 and enforce() == 1, out)
tc = Map.get('tcfg'); tc.idx_update(0, 4)

def conn(src, port):
    fam = 6 if ':' in src else 4
    s = socket.socket(socket.AF_INET6 if fam == 6 else socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(3); s.bind((src, 0)); s.connect(('127.0.0.1' if src.startswith('127.') else DST[fam], port)); return s
def rst(s): s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0)); s.close()
def moved(s0, name, n, t=5.0):
    """bounded wait for the event a case is about: counter `name` moved by n"""
    end = time.time() + t
    while time.time() < end:
        if sdelta(s0, stats()).get(name, 0) >= n: return True
        time.sleep(0.01)
    return False
def junk(src, port=80, data=None):
    """ask for a denied name from src: dropped, never accepted"""
    s0 = stats(); a0 = acc(); s = conn(src, port); s.sendall(data or b'GET / HTTP/1.1\r\nHost: ' + DENIED + b'\r\n\r\n')
    ok = moved(s0, 'drop_name', 1) and acc() == a0; rst(s); check('  junk request from %s dropped' % src, ok)
def resend(tag, src, blocked):
    """half a request, then silence: blocked = segment 1 and two retransmits are dropped, nothing accepted; else the first retransmit is accepted"""
    s0 = stats(); a0 = acc(80); s = conn(src, 80); s.sendall(HTTP1)
    if blocked: seen = moved(s0, 'drop_hold', 3)
    else:
        end = time.time() + 5
        while acc(80) == a0 and time.time() < end: time.sleep(0.01)
        seen = True
    a = acc(80) - a0; d = sdelta(s0, stats()); rst(s)
    check(tag, seen and a == (0 if blocked else 1) and (blocked or d.get('drop_hold') == 1), 'accepted=%d %s' % (a, fmt_d(d)))
def served(tag, src, port, data):
    a0 = acc(port); s = conn(src, port); s.sendall(data)
    try: got = s.recv(65536)
    except OSError as e: got = repr(e).encode()
    rst(s); check(tag, got.startswith(b'\x16\x03\x03' if port == 443 else b'HTTP/1.1 200') and acc(port) - a0 == 1, got[:20])

# intent: a source with no junk history keeps the exception (a slow real client is not hung)
resend('unknown source: retransmit let through', V4[1], False)
# intent: after one junk name, the same source's resent half request never reaches the server
junk(V4[2]); resend('junk source: every retransmit dropped, never accepted', V4[2], True)
# intent: the memory is per source, not global
resend('another source is unaffected', V4[3], False)
# intent: a junk name that was itself split (judged on the held flow) counts too
junk(V4[4], 443, LATE.replace(ALLOWED, DENIED)); resend('source of a split junk name: retransmit dropped', V4[4], True)
# intent: a listed source is not banned: complete and split requests for a real name are served
served('junk source, real name in one segment: served', V4[2], 80, b'GET / HTTP/1.1\r\nHost: ' + ALLOWED + b'\r\n\r\n')
served('junk source, real name in segment 2: served', V4[2], 443, LATE)
# intent: home and loopback clients never lose the exception
for a in ('192.168.77.5', '127.0.0.1', 'fd00:77::5'):
    junk(a); resend('private source %s: retransmit still let through after a junk name' % a, a, False)
# intent: IPv6 is remembered per /64 (a host has all of it), and only that /64
junk(V6[1]); resend('IPv6: other address in the same /64: dropped', V6[2], True); resend('IPv6: another /64 is unaffected', V6[3], False)
# intent: the memory ends after one hour (the stored time is moved back instead of waiting)
fd, e = obj_get(PIN + '/junk')
def age(src, sec):
    kb = ctypes.create_string_buffer(socket.inet_aton(src).ljust(16, b'\0'), 16); vb = ctypes.create_string_buffer(struct.pack('<Q', max(0, time.clock_gettime_ns(time.CLOCK_MONOTONIC) + HOUR - sec * 10**9)), 8)
    return bpf(2, struct.pack('<IxxxxQQQ', fd, ctypes.addressof(kb), ctypes.addressof(vb), 0))[0]
HOUR = 3600 * 10**9   # the value is the expiry time
check('junk map is pinned', fd >= 0)
if fd >= 0:
    age(V4[5], 3590); resend('junk name 3590 s ago: dropped', V4[5], True)
    age(V4[6], 3601); resend('junk name 3601 s ago: let through again', V4[6], False)
# intent: modes below 4 hold nothing, junk history changes nothing there
tc.idx_update(0, 2); s0 = stats(); a0 = acc(80); s = conn(V4[2], 80); s.sendall(HTTP1); ok = moved(s0, 'pass_trunc', 1)
end = time.time() + 3
while acc(80) == a0 and time.time() < end: time.sleep(0.01)
check('mode 2: junk source, first segment passes as before', ok and acc(80) - a0 == 1); rst(s)
srv.terminate(); summary()
