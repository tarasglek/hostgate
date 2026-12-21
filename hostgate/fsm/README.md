# hostgate follow-up path: model and trace replay

`hostgate.qnt` models one TCP flow through the split-first-segment path, from the README (not from the code):
per-flow state none / pending (segs, bytes) / decided A or D / limit, the server's in-order bytes and
out-of-order queue, mode 0-3 plus one mode change. Events: `next`, `next2` (two pieces in one skb),
`big` (the rest in one skb, GRO), `dup`, `overlap`, `hole` (the fill is the next `next`), `lost`
(pending entry evicted, one event, not an LRU model), `up`/`down` (mode change). Two streams: a
real Chrome 159 hello (name at 1800-1824; cuts 400 … 1600, 1812 inside the name, 1838) and the same hello
padded so the name sits beyond the window (cuts 1452, 2904, 4095, 4096, 4097, 5442). No world model.

Invariants (`inv`, checked on every trace by `quint run`): mode <= 1 drops nothing on the split path;
denied in mode >= 2, the server gets no new byte while the mode stays >= 2; no pending entry after a
verdict or the limit; every verdict has an event; shadow (mode 1) = mode 2 on the same arrivals up to
the first drop (step by step: counter and events).
Listed exception (README "Holes"): after a shadow pass of out-of-order bytes the two runs see
different arrivals; if the fill reaches those bytes without a name, shadow reports `pass_ooo` where mode 2
would judge the resend. It lies after mode 2's first drop, so the equivalence above holds without it.

```sh
QUINT=~/.cache/quint-tool/node_modules/.bin/quint hostgate/fsm/export.py   # all 8776 traces of 4 events + 6 witnesses -> tests/fixtures/fsm-traces.json.gz
quint test hostgate/fsm/hostgate.qnt --main hostgateTest                    # witnesses on the model
hostgate/vm/vmrun.sh fsm             # replay every trace through the loaded program (~30 s)
hostgate/fsm/mutants.sh && hostgate/vm/vmrun.sh fsm-mutants   # 5 planted bugs, each must go red
```

The driver (`tests/fsm.py`) sends each step as one skb with the raw sender (`tests/rawflow.py`) and
proves it from the counters (exactly the model's verdict, plus the child's duplicate `pass_other` for the
skb that creates the socket), then compares the server's in-order bytes (rx_queue of a server that
never reads), the pending entry (present, segs, len) and, per flow, the events (stage, verdict, segs, len, bytes).
Not observable here: a drop of bytes that sit behind a hole anyway (they never reach the server either way).
