#!/usr/bin/env python3
"""Summarise hostgate split-first-segment events and join them to Caddy's access log.

usage (as root on the host): python3 -I trunc-report.py ACCESS_LOG [--since '7 days ago']
Reads `journalctl -u hostgate-log -o cat`, decodes the HTTP Host / TLS SNI from each event's bytes,
and joins flows to access-log lines on remote_ip + remote_port. Prints totals, then one line per flow.
"""
import collections, gzip, glob, json, re, subprocess, sys


def sni(b):
    """Return the SNI from a (possibly partial) TLS record carrying a ClientHello, or None."""
    try:
        if b[0] != 0x16 or b[5] != 0x01:
            return None
        o = 9 + 2 + 32                       # record hdr 5 + hs hdr 4, version, random
        o += 1 + b[o]                        # session id
        o += 2 + int.from_bytes(b[o:o + 2], 'big')   # cipher suites
        o += 1 + b[o]                        # compression
        end = o + 2 + int.from_bytes(b[o:o + 2], 'big')
        o += 2
        while o + 4 <= min(end, len(b)):
            t, l = int.from_bytes(b[o:o + 2], 'big'), int.from_bytes(b[o + 2:o + 4], 'big')
            if t == 0:
                n = int.from_bytes(b[o + 7:o + 9], 'big')
                return b[o + 9:o + 9 + n].decode('ascii', 'replace')
            o += 4 + l
    except IndexError:
        pass
    return None


def host(b):
    m = re.search(rb'\r\nHost:[ \t]*([^\r\n:]+)', b, re.I)
    return m.group(1).decode('ascii', 'replace').lower() if m else None


def main():
    log, since = sys.argv[1], '7 days ago'
    if '--since' in sys.argv:
        since = sys.argv[sys.argv.index('--since') + 1]
    out = subprocess.run(['journalctl', '-q', '-u', 'hostgate-log', '-o', 'cat', '--since', since],
                         capture_output=True, text=True, check=True).stdout
    flows = collections.OrderedDict()        # (src, sport) -> {events}
    for line in out.splitlines():
        if not line.startswith('{'):
            continue
        e = json.loads(line)
        if 'hex' not in e:                   # name-only event: not a split first segment
            continue
        f = flows.setdefault((e['src'], e['sport']), {'dport': e['dport'], 't': e['t'], 'ev': []})
        b = bytes.fromhex(e['hex'])
        e['name'] = sni(b) if e['dport'] == 443 else host(b)
        f['ev'].append(e)
    acc = {}
    for p in sorted(glob.glob(log + '*')):
        op = gzip.open if p.endswith('.gz') else open
        for line in op(p, 'rt', errors='replace'):
            try:
                j = json.loads(line)
                r = j['request']
            except (ValueError, KeyError):
                continue
            k = (r.get('remote_ip'), int(r.get('remote_port') or 0))
            if k[0] in {s for s, _ in flows}:
                ua = ((r.get('headers') or {}).get('User-Agent') or ['-'])[0]
                acc.setdefault(k, (r.get('host'), r.get('proto'), j.get('status'), ua[:70]))
    final = collections.Counter()
    for k, f in flows.items():
        last = f['ev'][-1]
        final[(f['dport'], last['verdict'] if last['stage'] == 1 else 'no follow-up verdict')] += 1
    print('flows with a split first segment: %d' % len(flows))
    for (port, v), n in sorted(final.items()):
        print('  port %d  %-22s %d' % (port, v, n))
    print('joined to access log: %d' % sum(1 for k in flows if k in acc))
    print('\nsrc sport dport final name segs first_len | access-log host proto status UA')
    for k, f in flows.items():
        last = f['ev'][-1]
        v = last['verdict'] if last['stage'] == 1 else '-'
        print(k[0], k[1], f['dport'], v, last['name'], last['segs'], f['ev'][0]['plen'], '|', *acc.get(k, ('-',)))


if __name__ == '__main__':
    main()
