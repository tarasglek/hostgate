#!/usr/bin/env python3
"""Export every trace of hostgate.qnt up to DEPTH events (default 4) plus the named witnesses to tests/fixtures/fsm-traces.json.gz for tests/fsm.py.
Runs quint (QUINT=path, default `npx @informalsystems/quint`); checks every invariant on the way (quint run --invariant inv).
usage: hostgate/fsm/export.py [DEPTH]   (default 4)"""
import gzip, json, os, subprocess, sys, tempfile
H = os.path.dirname(os.path.abspath(__file__)); D = int(sys.argv[1]) if len(sys.argv) > 1 else 4
Q = os.environ.get('QUINT', 'npx @informalsystems/quint').split()
def val(x):
    if isinstance(x, dict):
        if '#bigint' in x: return int(x['#bigint'])
        if '#tup' in x: return [val(v) for v in x['#tup']]
        if '#set' in x: return sorted((val(v) for v in x['#set']), key=json.dumps)
        return {k: val(v) for k, v in x.items() if k != '#meta'}
    if isinstance(x, list): return [val(v) for v in x]
    return x
def slim(t):
    st0 = t[0]['st']
    return {'s': st0['s'], 'kind': st0['kind'], 'mode': st0['mode'],
            'steps': [{k: x['ob'][k] for k in ('e', 'a', 'b', 'acc', 'ctr', 'ev', 'drop', 'rcv', 'pend', 'psegs', 'plen', 'mode')} for x in t[1:]]}
with tempfile.TemporaryDirectory() as tmp:
    out = os.path.join(tmp, 't.itf.json')
    r = subprocess.run(Q + ['run', os.path.join(H, 'hostgate.qnt'), '--main', 'depth%d' % D, '--max-steps', '0', '--max-samples', '1', '--invariant', 'inv', '--out-itf', out], capture_output=True, text=True)
    if r.returncode: sys.exit('quint run: invariant violated or error\n' + r.stdout[-3000:] + r.stderr[-2000:])
    traces = [slim(t) for t in val(json.load(open(out))['states'][0]['depth%d::hostgate::traceSet' % D])]
    r = subprocess.run(Q + ['test', os.path.join(H, 'hostgate.qnt'), '--main', 'hostgateTest'], capture_output=True, text=True)
    if r.returncode: sys.exit('quint test failed\n' + r.stdout[-3000:])
    o = os.path.join(tmp, 'w.itf.json')
    r = subprocess.run(Q + ['run', os.path.join(H, 'hostgate.qnt'), '--main', 'witnesses', '--init', 'winit', '--step', 'wstep', '--max-steps', '0', '--max-samples', '1', '--out-itf', o], capture_output=True, text=True)
    if r.returncode: sys.exit('quint witnesses\n' + r.stdout[-2000:] + r.stderr[-2000:])
    m = json.load(open(o))['states'][0]['wit']['#map']
    wit = {val(k): slim(val(v)) for k, v in m}
dst = os.path.join(H, '..', 'tests', 'fixtures', 'fsm-traces.json.gz')
with gzip.GzipFile(dst, 'wb', mtime=0) as g:
    g.write(json.dumps({'depth': D, 'witnesses': wit, 'traces': sorted(traces, key=json.dumps)}, separators=(',', ':')).encode())
print('%d traces (depth %d) + %d witnesses -> %s' % (len(traces), D, len(wit), os.path.normpath(dst)))
