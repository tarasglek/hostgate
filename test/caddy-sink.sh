#!/bin/sh
# Test for deploy/rb-caddy-sink with a fake `caddy` on PATH that records its argv.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); SINK=$HERE/../deploy/rb-caddy-sink
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"; printf '#!/bin/sh\necho "$@" > %s/argv\nexit ${FAKE_RC:-0}\n' "$T" > "$T/bin/caddy"; chmod +x "$T/bin/caddy"
fails=0; chk() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2'"; fails=$((fails+1)); fi; }
printf 'a.ex.dev\nex.dev\n' > "$T/names"
# Intent: renders one matcher line with all names in order, then reloads with the given Caddyfile.
PATH=$T/bin:$PATH "$SINK" "$T/names" "$T/hosts.caddy" /etc/caddy/Caddyfile; chk "rc" $? 0
chk "matcher" "$(tail -1 "$T/hosts.caddy")" "@rb_allowed host a.ex.dev ex.dev"
chk "reload argv" "$(cat "$T/argv")" "reload --config /etc/caddy/Caddyfile --adapter caddyfile"
chk "no temp left" "$(ls "$T" | tr '\n' ' ')" "argv bin hosts.caddy names "
# Intent: empty list still yields a valid matcher that matches nothing.
: > "$T/names"; PATH=$T/bin:$PATH "$SINK" "$T/names" "$T/hosts.caddy" X
chk "empty list" "$(tail -1 "$T/hosts.caddy")" "@rb_allowed host rb-none.invalid"
# Intent: a failed reload is the sink's exit status (rb-allowlist then exits 1).
FAKE_RC=3 PATH=$T/bin:$PATH "$SINK" "$T/names" "$T/hosts.caddy" X; chk "reload failure propagates" $? 3
# Intent: unreadable names file fails before touching the output.
before=$(cat "$T/hosts.caddy"); PATH=$T/bin:$PATH "$SINK" "$T/missing" "$T/hosts.caddy" X 2>/dev/null; rc=$?
[ $rc -ne 0 ] && chk "missing names fails, output kept" "$(cat "$T/hosts.caddy")" "$before" || chk "missing names fails" $rc nonzero
[ $fails = 0 ] && echo "caddy-sink: all passed"
[ $fails = 0 ]
