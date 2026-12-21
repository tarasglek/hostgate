"""ClientHello / HTTP request builders shared by tests."""
import struct, os, random


def u16(n): return struct.pack('!H', n)
def u24(n): return struct.pack('!I', n)[1:]


def ext(t, data): return u16(t) + u16(len(data)) + data


def sni_ext(name, name_type=0, fix=None):
    nb = name if isinstance(name, bytes) else name.encode()
    body = u16(len(nb) + 3) + bytes([name_type]) + u16(len(nb)) + nb
    return ext(0, body)


def hello(exts, sid=b'', cs=b'\x13\x01\x13\x02\xc0\x2b', comp=b'\x00', ver=b'\x03\x03', random_=None,
          split_records=None, ext_len_override=None, rec_ver=b'\x03\x01'):
    rnd = random_ if random_ is not None else bytes(32)
    ebytes = b''.join(exts)
    elen = len(ebytes) if ext_len_override is None else ext_len_override
    body = ver + rnd + bytes([len(sid)]) + sid + u16(len(cs)) + cs + bytes([len(comp)]) + comp + u16(elen) + ebytes
    hs = b'\x01' + u24(len(body)) + body
    if split_records:
        out = b''
        i = 0
        for part in split_records:
            out += b'\x16' + rec_ver + u16(len(hs[i:i + part])) + hs[i:i + part]; i += part
        out += b'\x16' + rec_ver + u16(len(hs[i:])) + hs[i:]
        return out
    return b'\x16' + rec_ver + u16(len(hs)) + hs


def std_exts(extra_before=(), name=None, extra_after=()):
    e = list(extra_before)
    if name is not None: e.append(sni_ext(name))
    e += [ext(10, u16(4) + b'\x00\x1d\x00\x17'), ext(11, b'\x01\x00'), ext(35, b''), ext(16, b'\x00\x05\x02h2'),
          ext(43, b'\x04\x03\x04\x03\x03'), ext(13, u16(4) + b'\x04\x03\x08\x04')]
    e += list(extra_after)
    return e


def http(method='GET', path='/', host='echo.poc.test', headers=(), version='HTTP/1.1', body=b'', hostline=None,
         host_pos=0):
    hl = [hostline if hostline is not None else 'Host: %s' % host] if host is not None or hostline else []
    hs = list(headers)
    hs[host_pos:host_pos] = hl
    return (('%s %s %s\r\n' % (method, path, version)) + ''.join(h + '\r\n' for h in hs) + '\r\n').encode() + body
