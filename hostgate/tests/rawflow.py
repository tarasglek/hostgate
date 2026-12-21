"""Raw TCP sender for the follow-up tests (reorder.py, fsm.py): a real connect(), then the client socket goes into TCP_REPAIR (silent) and every data
segment is injected by hand with IPPROTO_RAW on lo; server segments are read with a raw IPPROTO_TCP socket. Needs tcp_timestamps=0 (no options)."""
from kt import *
TCP_REPAIR, TCP_REPAIR_QUEUE, TCP_QUEUE_SEQ, RECV_Q, SEND_Q = 19, 20, 21, 1, 2

def csum(b):
    if len(b) & 1: b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)); s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

class Flow:
    """one real TCP connection to the server whose data segments are injected by hand; offsets are stream offsets of the request."""
    def __init__(self, port, sport=0):
        self.port = port; self.srvseg = {}; self.ack_rel = 0
        self.rx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        self.tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self.a0 = acc(port)
        if sport:   # a fixed client port: events are matched to flows by port, so no port may serve two flows of one run
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); s.settimeout(2)
            s.bind(('127.0.0.1', sport)); s.connect(('127.0.0.1', port))
        else: s = csock(port, timeout=2)
        self.s = s
        s.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR, 1)
        s.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR_QUEUE, SEND_Q); self.snd = struct.unpack('I', s.getsockopt(socket.IPPROTO_TCP, TCP_QUEUE_SEQ, 4))[0]
        s.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR_QUEUE, RECV_Q); self.rcv = struct.unpack('I', s.getsockopt(socket.IPPROTO_TCP, TCP_QUEUE_SEQ, 4))[0]
        self.sport = s.getsockname()[1]
    def inject(self, off, data=b'', flags=0x18):
        tcp = struct.pack('!HHIIBBHHH', self.sport, self.port, (self.snd + off) & 0xffffffff, self.rcv, 5 << 4, flags, 0xffff, 0, 0) + data
        lo = socket.inet_aton('127.0.0.1')
        c = csum(lo + lo + struct.pack('!BBH', 0, 6, len(tcp)) + tcp); tcp = tcp[:16] + struct.pack('!H', c) + tcp[18:]
        ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), random.randrange(1, 65535), 0x4000, 64, 6, 0, lo, lo)
        ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
        self.tx.sendto(ip + tcp, ('127.0.0.1', 0))
    def pump(self, timeout=0.0):
        end = time.time() + timeout
        while True:
            r, _, _ = select.select([self.rx], [], [], max(0, end - time.time()))
            if not r: return
            p = self.rx.recv(65535); ihl = (p[0] & 15) * 4
            sp, dp, seq, ack, off, fl = struct.unpack('!HHIIBB', p[ihl:ihl + 14])
            if sp == self.port and dp == self.sport:
                d = p[ihl + (off >> 4) * 4:]
                if d: self.srvseg[seq] = d
                if fl & 0x10: self.ack_rel = max(self.ack_rel, (ack - self.snd) & 0xffffffff)
    def reply(self):
        out = b''; cur = self.rcv
        while cur in self.srvseg: out += self.srvseg[cur]; cur = (cur + len(self.srvseg[cur])) & 0xffffffff
        return out
    def wait_reply(self, timeout):
        end = time.time() + timeout
        while not self.reply() and time.time() < end: self.pump(max(0.0, min(0.05, end - time.time())))
        self.pump(0.0)
        return self.reply()
    def close(self):
        self.inject(self.ack_rel, flags=0x14)   # RST at the server's rcv_nxt: tears down whatever is left of the server socket (data-less segments pass)
        self.s.close(); self.rx.close(); self.tx.close()

