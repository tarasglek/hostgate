"""dropped-names.py on fixtures (runs on the host, no VM): python3 -I hostgate/tests/dropped_names_test.py
Name-only and full (hex) drop_name events are counted per name, other verdicts and non-JSON lines skipped; a name is flagged when any
--allow copy had it or a Caddyfile site (exact or *.wildcard) serves it; snippets, global options, comments and port-only sites are not sites."""
import os, subprocess, sys
D = os.path.dirname(os.path.abspath(__file__)); F = os.path.join(D, 'fixtures', 'dropped-names')
r = subprocess.run([sys.executable, '-I', os.path.join(D, '..', 'tools', 'dropped-names.py'), '--allow', os.path.join(F, 'hosts.2026-11'),
                    '--allow', os.path.join(F, 'hosts'), '--caddy-sites', os.path.join(F, 'Caddyfile')],
                   stdin=open(os.path.join(F, 'events.jsonl')), capture_output=True, text=True)
want = open(os.path.join(F, 'expected.txt')).read()
if r.returncode != 0 or r.stdout != want:
    print('FAIL dropped-names output\n--- got (rc %d)\n%s%s--- want\n%s' % (r.returncode, r.stdout, r.stderr, want)); sys.exit(1)
print('PASS dropped-names output (%d lines)' % len(want.splitlines()))
