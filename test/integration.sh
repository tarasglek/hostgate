#!/bin/bash
# Integration test for rb-allowlist against a temp apps dir.
# usage: test/integration.sh path/to/rb-allowlist
# Sync without sleeps: the sink writes the published list into a FIFO and blocks
# until the test reads it, so every read below is exactly one publish+push.
# `timeout` only turns a hang into a failure; nothing is retried.
set -u
BIN=$(realpath "$1"); HERE=$(cd "$(dirname "$0")" && pwd)
# tmpfs by default: the overflow burst is ~max_queued_events mkdirs
T=$(mktemp -d "${RBN_TMP:-/dev/shm}/rbn-it.XXXXXX"); trap 'chmod -R u+rwx "$T"; rm -rf "$T"' EXIT
fails=0; pass=0
ok()   { pass=$((pass+1)); echo "ok   $1"; }
bad()  { fails=$((fails+1)); echo "FAIL $1"; [ -n "${2:-}" ] && printf '     got: %q\n' "$2"; }
expect() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "$2"; }

setup() { # fresh dirs for one scenario
  D=$T/$1; mkdir -p "$D/apps" "$D/sites" "$D/run"
  echo 'DOMAIN_SUFFIX="ex.dev"' > "$D/env"; F=$D/fifo; mkfifo "$F"; OUT=$D/run/names; LOG=$D/log
}
start() { # extra args are passed as further --exec options before the fifo sink
  timeout 30 "$BIN" --suffix-from "$D/env" --app-dir "$D/apps" --host-dir "$D/sites" --list "$OUT" "$@" \
    --exec "sh $HERE/fifo-sink.sh $F $OUT" 2>"$LOG" & PID=$!
}
push() { timeout 10 cat "$F"; }            # one push; hang -> timeout -> mismatch
stopped() { wait "$PID"; RC=$?; }          # daemon exit code into RC (124 = hung)

# --- Main flow: initial publish, mkdir, no-op event, rmdir, rename, overflow.
setup main
mkdir "$D/apps/blog" "$D/apps/www" "$D/apps/logs" "$D/apps/Bad_name"; touch "$D/sites/ha.example.net.caddy"
start
# Intent: start publishes sorted list: apps, apex via www, sites.d name; invalid label skipped.
expect "initial list" "$(push)" "$(printf 'blog.ex.dev\nex.dev\nha.example.net\nlogs.ex.dev\nwww.ex.dev')"
expect "names file matches" "$(cat "$OUT")" "$(printf 'blog.ex.dev\nex.dev\nha.example.net\nlogs.ex.dev\nwww.ex.dev')"
rg -q 'skipping app "Bad_name"' "$LOG" && ok "invalid label logged" || bad "invalid label logged"
# Intent: mkdir adds a name.
mkdir "$D/apps/new"
expect "mkdir" "$(push)" "$(printf 'blog.ex.dev\nex.dev\nha.example.net\nlogs.ex.dev\nnew.ex.dev\nwww.ex.dev')"
# Intent: an event that does not change the list (file created) does not push;
# the next push must already reflect the rmdir that follows.
touch "$D/apps/plainfile"; rmdir "$D/apps/blog"
expect "no-op event then rmdir" "$(push)" "$(printf 'ex.dev\nha.example.net\nlogs.ex.dev\nnew.ex.dev\nwww.ex.dev')"
# Intent: rename is seen as remove+add; removing www drops the apex.
mv "$D/apps/new" "$D/apps/renamed"
expect "rename" "$(push)" "$(printf 'ex.dev\nha.example.net\nlogs.ex.dev\nrenamed.ex.dev\nwww.ex.dev')"
rmdir "$D/apps/www"
expect "no www no apex" "$(push)" "$(printf 'ha.example.net\nlogs.ex.dev\nrenamed.ex.dev')"
# Intent: sites.d is watched too.
touch "$D/sites/x.other.net.caddy"
expect "sites.d add" "$(push)" "$(printf 'ha.example.net\nlogs.ex.dev\nrenamed.ex.dev\nx.other.net')"
# Intent: renaming the apps dir away kills the watch -> exit 1, names file untouched.
before=$(cat "$OUT"); mv "$D/apps" "$D/apps.moved"
stopped; expect "apps dir moved -> exit 1" "$RC" 1
expect "file kept after move" "$(cat "$OUT")" "$before"

# --- --lan-dir: a second app dir with its own suffix.
# Intent: each dir gets only its own suffix, the lan dir is watched too, and moving an app between dirs moves its name.
# A sites.d file without a dot (lan.caddy) is shared config, not a host name.
setup lan; mkdir "$D/lan" "$D/apps/a" "$D/apps/logs" "$D/lan/w"; touch "$D/sites/lan.caddy"
start --lan-dir "in.test=$D/lan"
expect "lan initial" "$(push)" "$(printf 'a.ex.dev\nlogs.ex.dev\nw.in.test')"
mkdir "$D/lan/new"
expect "lan mkdir" "$(push)" "$(printf 'a.ex.dev\nlogs.ex.dev\nnew.in.test\nw.in.test')"
rmdir "$D/apps/logs"
expect "public name gone" "$(push)" "$(printf 'a.ex.dev\nnew.in.test\nw.in.test')"
# Intent: losing the lan dir is fatal like the apps dir; a bad flag value is refused.
rm -r "$D/lan"; stopped; expect "lan dir deleted -> exit 1" "$RC" 1
start --lan-dir "$D/apps"; stopped; expect "lan-dir without suffix -> exit 2" "$RC" 2

# --- Q_overflow leads to a full rescan, not a lost update or an exit.
# A second sink blocks on a gate FIFO, so the daemon is provably not reading inotify
# while we queue more than max_queued_events; then we open the gate.
setup overflow; G=$D/gate; mkfifo "$G.in" "$G.out"; mkdir "$D/apps/a"
start --exec "sh $HERE/gate-sink.sh $G"   # sinks: gate, then fifo
: > "$G.in"; : > "$G.out"                  # pass the gate for the initial push
expect "overflow: initial" "$(push)" "a.ex.dev"
mkdir "$D/apps/trigger"
: > "$G.in"                                # returns only once the daemon is inside the gate sink
Q=$(cat /proc/sys/fs/inotify/max_queued_events); N=$((Q/2 + 100))
(cd "$D/apps" && seq -f 'q%g' 1 "$N" | xargs mkdir && seq -f 'q%g' 2 "$N" | xargs rmdir)
: > "$G.out"; expect "overflow: trigger push" "$(push)" "$(printf 'a.ex.dev\ntrigger.ex.dev')"
: > "$G.in"; : > "$G.out"; expect "overflow: rescan push" "$(push)" "$(printf 'a.ex.dev\nq1.ex.dev\ntrigger.ex.dev')"
rg -q 'overflow' "$LOG" && ok "overflow happened" || bad "overflow happened" "$(tail -3 "$LOG")"
kill "$PID"; wait "$PID" 2>/dev/null

# --- apps dir deleted.
setup deleted; start
expect "empty list is valid" "$(push)" ""
rmdir "$D/apps"
stopped; expect "apps dir deleted -> exit 1" "$RC" 1
rg -q 'fatal: watched dir gone' "$LOG" && ok "one fatal line" || bad "one fatal line" "$(cat "$LOG")"

# --- sites.d deleted.
setup sitesdel; start; push >/dev/null; rmdir "$D/sites"
stopped; expect "sites dir deleted -> exit 1" "$RC" 1

# --- apps dir missing at start: exit 1, nothing published.
setup missing; rmdir "$D/apps"; start
stopped; expect "missing apps -> exit 1" "$RC" 1
[ -e "$OUT" ] && bad "no file when apps missing" || ok "no file when apps missing"

# --- DOMAIN_SUFFIX missing: exit 1.
setup nosuffix; echo 'OTHER=1' > "$D/env"; start
stopped; expect "no DOMAIN_SUFFIX -> exit 1" "$RC" 1

# --- Start always publishes, even if the file already holds the same list.
setup restart; mkdir "$D/apps/a"; printf 'a.ex.dev\n' > "$OUT"; ino=$(stat -c %i "$OUT"); start
expect "republish on start" "$(push)" "a.ex.dev"
[ "$(stat -c %i "$OUT")" != "$ino" ] && ok "file replaced on start" || bad "file replaced on start"
kill "$PID"; wait "$PID" 2>/dev/null

# --- Sinks run in order; a failing sink exits 1 and later sinks do not run.
setup sinks2
timeout 30 "$BIN" --suffix-from "$D/env" --app-dir "$D/apps" --list "$OUT" \
  --exec "sh $HERE/append-sink.sh $D/order one" --exec "sh $HERE/append-sink.sh $D/order two" \
  --exec "false" --exec "sh $HERE/append-sink.sh $D/order three" 2>"$LOG"
expect "failing sink -> exit 1" "$?" 1
expect "sink order, stop at failure" "$(cat "$D/order")" "$(printf 'one\ntwo')"

# --- Sinks do not inherit the inotify fd (close-on-exec).
setup cloexec
timeout 30 "$BIN" --suffix-from "$D/env" --app-dir "$D/apps" --list "$OUT" \
  --exec "sh $HERE/fd-sink.sh $D/fds" --exec "false" 2>"$LOG"
expect "no inotify fd in sink" "$(cat "$D/fds")" 0

# --- Scan error mid-run (EACCES on stat): exit 1, never publish after a failed scan.
if [ "$(id -u)" != 0 ]; then
  setup scanerr; mkdir -p "$D/locked/d"; mkdir "$D/apps/a"; start
  expect "scanerr initial" "$(push)" "a.ex.dev"
  chmod 000 "$D/locked"; ln -s ../locked/d "$D/apps/c"
  stopped; expect "scan error -> exit 1" "$RC" 1
  expect "file unchanged after scan error" "$(cat "$OUT")" "a.ex.dev"
else echo "skip scan error (root)"; fi

echo "integration: $pass passed, $fails failed"
[ "$fails" = 0 ]
