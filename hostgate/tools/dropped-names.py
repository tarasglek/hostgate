#!/usr/bin/env python3
"""Dropped names by count, flagging the ones that look like real apps (an allowlist ever had them, or a Caddy site serves them).

usage: journalctl -u hostgate-log -o cat --since today | python3 -I dropped-names.py [--allow FILE]... [--caddy-sites FILE]...
Reads hostgate-log JSON lines on stdin and counts every drop_name event: the name-only ones ("name", stage 0, default mask)
and full ones ("hex", any stage; the name is parsed from the bytes). Stage-1 events in shadow mode are would-drops.
--allow: an rb-allowlist hosts file (one name per line); give old copies too. --caddy-sites: a Caddyfile (site addresses,
wildcards like *.example.test match one label). Prints `count name flags`, most dropped first; flags: allow:FILE, caddy:FILE.
"""
import argparse, collections, importlib.util, json, os, re, sys

sys.dont_write_bytecode = True   # trunc-report.py is loaded as a module: no __pycache__ next to it

_tr = importlib.util.spec_from_file_location('trunc_report', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'trunc-report.py'))
tr = importlib.util.module_from_spec(_tr)
_tr.loader.exec_module(tr)


def norm(n):
    return n.strip().lower().rstrip('.')


def allow_names(path):
    with open(path, errors='replace') as f:
        return {norm(l) for l in f if l.strip() and not l.lstrip().startswith('#')}


def caddy_sites(path):
    """site addresses of a Caddyfile: the tokens before a top-level `{`, minus scheme, port and path; snippets and global options skipped."""
    sites, depth, head = set(), 0, []
    with open(path, errors='replace') as f:
        text = re.sub(r'(?m)(^|\s)#.*$', '', f.read())
    for tok in re.findall(r'[{}]|[^\s{},]+', text):
        if tok == '{':
            if depth == 0:
                for a in head:
                    if a.startswith('(') or a.startswith('{$'):
                        continue
                    a = re.sub(r'^[a-z]+://', '', a).split('/')[0]
                    a = re.sub(r':\d*$', '', a)
                    if a and not a[0].isdigit():
                        sites.add(norm(a))
            head = []
            depth += 1
        elif tok == '}':
            depth = max(depth - 1, 0)
        elif depth == 0:
            head.append(tok)
    return sites


def site_match(name, sites):
    if name in sites:
        return True
    return '.' in name and '*.' + name.split('.', 1)[1] in sites


def event_name(e):
    if 'name' in e:
        return e['name']
    try:
        b = bytes.fromhex(e.get('hex', ''))
    except ValueError:
        return None
    return tr.sni(b) if e.get('dport') == 443 else tr.host(b)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--allow', action='append', default=[])
    ap.add_argument('--caddy-sites', action='append', default=[])
    a = ap.parse_args(argv)
    allows = [(p, allow_names(p)) for p in a.allow]
    caddies = [(p, caddy_sites(p)) for p in a.caddy_sites]
    cnt = collections.Counter()
    for line in sys.stdin:
        i = line.find('{')
        if i < 0:
            continue
        try:
            e = json.loads(line[i:])
        except ValueError:
            continue
        if e.get('verdict') != 'drop_name':
            continue
        n = event_name(e)
        cnt[norm(n) if n else '(none)'] += 1
    flagged = 0
    for n, c in sorted(cnt.items(), key=lambda x: (-x[1], x[0])):
        fl = ['allow:' + os.path.basename(p) for p, s in allows if n in s] + ['caddy:' + os.path.basename(p) for p, s in caddies if site_match(n, s)]
        flagged += bool(fl)
        shown = ''.join(ch if ' ' < ch < '\x7f' else '\\x%02x' % ord(ch) for ch in n)   # a name is client bytes: no raw control bytes to the terminal
        print('%7d %s%s' % (c, shown, ('  ' + ' '.join(fl)) if fl else ''))
    print('%d dropped names, %d events, %d flagged as real apps' % (len(cnt), sum(cnt.values()), flagged))
    return 0


if __name__ == '__main__':
    sys.exit(main())
