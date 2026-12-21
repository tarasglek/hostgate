cd /tests
. /tests/prep.sh
FSM_OBJS="$(for o in /tests/mutants/*.bpf.o; do n=${o##*/}; printf '%s=%s ' "${n%.bpf.o}" "$o"; done)" python3 -u fsm.py
