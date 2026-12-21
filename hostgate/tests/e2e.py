"""End to end in the VM: real rb-allowlist (inotify) -> hostgate-load-list -> hostgate-canary -> record sink, against the K1 program
and tests/server.py on :80. Sync without sleeps: the last sink writes the list into a FIFO and blocks until read,
so each fifo read is exactly one publish whose kernel sinks already succeeded."""
from kt import *
S = 'ex.dev'; T = '/run/e2e'
os.makedirs(T + '/apps/blog'); os.makedirs(T + '/run')
open(T + '/env', 'w').write('DOMAIN_SUFFIX=%s\n' % S)
FIFO = T + '/fifo'; os.mkfifo(FIFO)

# intent: hostgate-attach -A pins prog and maps but attaches nothing (systemd's BPFProgram= does that in production).
out = sh('hostgate-attach -A -o /tests/hostgate.bpf.o -p %s -e 0 2>&1' % PIN)
check('hostgate-attach -A pins prog, no link', os.path.exists(PIN + '/prog') and not os.path.exists(PIN + '/link'), out)
srv = start_server()
# intent: with the program only pinned, the canary sees an answer (silent-open is detected).
r = subprocess.run(['hostgate-canary', '127.0.0.1:80'], capture_output=True)
check('canary fails when not attached', r.returncode == 1, r.returncode)
check('attach (hostgate-attach, reuses pinned maps)', 'attached' in load_prog(0), '')

def push():
    r = subprocess.run(['timeout', '10', 'cat', FIFO], capture_output=True)
    return r.stdout.decode()
def start():
    return subprocess.Popen(['timeout', '60', 'rb-allowlist', '--suffix-from', T + '/env', '--app-dir', T + '/apps', '--list', T + '/run/names',
        '--exec', 'hostgate-load-list %s %s/run/names' % (PIN, T), '--exec', 'hostgate-canary 127.0.0.1:80',
        '--exec', 'sh /tests/rec-sink.sh %s %s/run/names' % (FIFO, T)], stderr=open(T + '/log', 'wb'))
def served(host):
    dt, got = one_http(host); return got.startswith(b'HTTP/1.1 200')
def dropped(host):
    a0 = acc(80); d, got = raw_try(80, [http_req(host)], wait=0.6); return d == 0 and got == b''

p = start()
# intent: start publishes, hostgate-load-list turns enforce on, canary passes, so the record sink runs.
check('initial push', push() == 'blog.%s\n' % S)
check('enforce=1 after first sync', enforce() == 1)
check('listed app served', served('blog.' + S))
check('unknown dropped', dropped('nope.' + S))
# intent: mkdir -> inotify -> rescan -> hostgate-load-list: first request after the push is served (time it).
t0 = time.time(); os.mkdir(T + '/apps/new'); got = push(); t1 = time.time()
check('mkdir push', got == 'blog.%s\nnew.%s\n' % (S, S), got)
ok = served('new.' + S); t2 = time.time()
check('mkdir -> first request served', ok, '')
log('mkdir->push %.1f ms, mkdir->served %.1f ms' % ((t1 - t0) * 1e3, (t2 - t0) * 1e3))
# intent: rmdir -> name dropped on the first request after the push.
t0 = time.time(); os.rmdir(T + '/apps/new'); got = push()
check('rmdir push', got == 'blog.%s\n' % S, got)
check('rmdir -> first request dropped', dropped('new.' + S))
log('rmdir->push %.1f ms' % ((time.time() - t0) * 1e3))
# intent: daemon gone -> pinned map keeps enforcing the last list (stale holds).
p.terminate(); p.wait()
check('stale: listed still served', served('blog.' + S))
check('stale: unknown still dropped', dropped('nope.' + S))
# intent: program detached (link pin removed) -> canary sink fails -> rb-allowlist exits 1, record sink not reached.
p = start(); check('restart push', push() == 'blog.%s\n' % S)
os.unlink(PIN + '/link')
os.mkdir(T + '/apps/after')
rc = p.wait()
check('detached -> canary fails -> rb-allowlist exit 1', rc == 1, (rc, open(T + '/log').read()[-200:]))
summary()
