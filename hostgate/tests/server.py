"""Test server (NO TCP_DEFER_ACCEPT, plain listen()): ports 80/443 on 0.0.0.0 and ::. Counts accept() in /run/hostgate/acc<port>.
Port 80: HTTP/1.x keep-alive echo (replies 'ok <host> <len> <sha1(body)>'). Port 443: TLS (self-signed) with same handler,
or if /run/hostgate/raw443 exists: raw mode (reads until 300ms quiet, replies 'RAW <n> <sha1>'),
or if /run/hostgate/hold443 exists: hold mode (never reads, closes on the peer's RST/FIN or after 30 s), so /proc/net/tcp rx_queue = bytes taken in order."""
import socket, threading, ssl, hashlib, os, sys, time

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/tests/cert.pem', '/tests/key.pem')

def note(f, c=b'.'):
    fd = os.open('/run/hostgate/' + f, os.O_WRONLY | os.O_APPEND); os.write(fd, c); os.close(fd)

def read_headers(c, buf):
    while b'\r\n\r\n' not in buf:
        r = c.recv(65536)
        if not r: return None, buf
        buf += r
    h, _, rest = buf.partition(b'\r\n\r\n')
    return h, rest

def handle_http(c, port):
    buf = b''
    while True:
        h, buf = read_headers(c, buf)
        if h is None: return
        lines = h.split(b'\r\n'); cl = 0; host = b'-'; close = lines[0].endswith(b'1.0')
        for l in lines[1:]:
            k, _, v = l.partition(b':')
            if k.strip().lower() == b'content-length': cl = int(v)
            if k.strip().lower() == b'host' and host == b'-': host = v.strip()
            if k.strip().lower() == b'connection' and v.strip().lower() == b'close': close = True
        while len(buf) < cl:
            r = c.recv(1 << 20)
            if not r: return
            buf += r
        body, buf = buf[:cl], buf[cl:]
        note('req%d' % port)
        out = b'ok %s %d %s' % (host, len(body), hashlib.sha1(body).hexdigest().encode())
        c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(out) + out)
        if close: return

def handle(c, port):
    try:
        c.settimeout(30)
        if port == 443:
            if os.path.exists('/run/hostgate/hold443'):
                import select
                p = select.poll(); p.register(c, select.POLLRDHUP)
                p.poll(30000)
                return
            if os.path.exists('/run/hostgate/raw443'):
                data = b''; c.settimeout(0.3)
                try:
                    while True:
                        r = c.recv(65536)
                        if not r: break
                        data += r
                except socket.timeout: pass
                c.sendall(b'RAW %d %s' % (len(data), hashlib.sha1(data).hexdigest().encode()))
                return
            c = ctx.wrap_socket(c, server_side=True)
        handle_http(c, port)
    except Exception as e:
        print('handler', port, repr(e)[:100], flush=True)
    finally:
        try: c.close()
        except Exception: pass

def listener(port, fam):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(('0.0.0.0' if fam == socket.AF_INET else '::', port))
    s.listen(int(os.environ.get('BACKLOG', '128')))
    return s

def loop(s, port):
    while True:
        c, a = s.accept()
        note('acc%d' % port)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=handle, args=(c, port), daemon=True).start()

for port in (80, 443):
    for fam in (socket.AF_INET, socket.AF_INET6):
        threading.Thread(target=loop, args=(listener(port, fam), port), daemon=True).start()
open('/run/hostgate/ready', 'w').close()
while True: time.sleep(3600)
