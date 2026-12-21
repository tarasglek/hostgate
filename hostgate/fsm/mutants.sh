#!/bin/bash
# Build planted-bug copies of hostgate.bpf.c into build/mutants/ (one per invariant); tests/fsm-mutants.sh expects each to go red.
set -e
H=$(cd "$(dirname "$0")/.." && pwd); O=$H/build/mutants; rm -rf "$O"; mkdir -p "$O"
mut() { # name, sed expression that must change the source
  sed "$2" "$H/hostgate.bpf.c" > "$O/$1.c"
  cmp -s "$H/hostgate.bpf.c" "$O/$1.c" && { echo "mutant $1: sed changed nothing" >&2; exit 1; }
  clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -I"$H" -c "$O/$1.c" -o "$O/$1.bpf.o"
}
mut limit_off_by_one   's/s->h.segs < MAXSEG)/s->h.segs <= MAXSEG)/'
mut no_pend_delete     '/emit(s, r, 1);$/{n;s/bpf_map_delete_elem(&pend, &k);/;/}'
mut shadow_drops       's/r != ST_PASS_OOO \&\& mode >= 2 \&\& enforcing()/r != ST_PASS_OOO \&\& mode >= 1 \&\& enforcing()/'
mut no_listener_limit  's/if (m \&\& plen >= WIN)/if (0 \&\& m \&\& plen >= WIN)/'
mut no_ooo_check       's/if ((__s32)skip < 0) {/if (0) {/'
ls "$O"/*.bpf.o
