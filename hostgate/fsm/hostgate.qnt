// hostgate.qnt - one TCP flow through the hostgate follow-up path (split first segment), written from README "Split first segments",
// not from hostgate.bpf.c. Finite: two fixed streams, segments only between cut points, segs capped by the 4-segment limit.
// No world model: the stream is known; an event is one skb arriving at the hook. Exported traces carry the expected observation
// after every step; tests/fsm.py replays each through the real program in the VM.
module hostgate {
  pure val WIN = 4096
  pure val MAXSEG = 4
  // S1: real Chrome 159 hello, SNI name at [1800, 1824). Cuts: 400-byte steps, 1812 inside the name, 1838 the end.
  // S2: the same hello with a 3604-byte padding extension before SNI: name at [5404, 5428), beyond the window. Cuts at 4095/4096/4097.
  type Stream = { total: int, nameEnd: int, cuts: List[int] }
  pure val S1: Stream = { total: 1838, nameEnd: 1824, cuts: [0, 400, 800, 1200, 1600, 1812, 1838] }
  pure val S2: Stream = { total: 5442, nameEnd: 5428, cuts: [0, 1452, 2904, 4095, 4096, 4097, 5442] }
  pure def strm(i: int): Stream = if (i == 1) S1 else S2

  type Ev = (int, str, int, int)	// (stage, verdict, segs, len)
  type St = {
    mode: int, s: int, kind: str, mchg: int,
    c: int, hi: int,			// client: end of the bytes sent in order; end of everything sent
    acc: bool,				// the child socket exists (first data passed the listener)
    flow: str,				// socket verdict: "none" | "pass" | "deny"
    pend: bool, exp: int, len: int, segs: int, oset: bool, olo: int, ohi: int,
    rcv: int, ooq: Set[(int, int)],	// server TCP: in-order end, queued out-of-order ranges
    denyAt: int				// server's in-order end when the flow was denied in mode >= 2 (-1: none)
  }
  type Obs = { e: str, a: int, b: int, acc: bool, ctr: str, ev: List[Ev], drop: bool, rcv: int, pend: bool, psegs: int, plen: int, mode: int }
  type Step = { st: St, ob: Obs }

  pure def init0(s: int, kind: str, mode: int): St = {
    mode: mode, s: s, kind: kind, mchg: 0, c: 0, hi: 0, acc: false, flow: "none",
    pend: false, exp: 0, len: 0, segs: 0, oset: false, olo: 0, ohi: 0, rcv: 0, ooq: Set(), denyAt: -1
  }
  pure def min(x: int, y: int): int = if (x < y) x else y
  pure def max(x: int, y: int): int = if (x > y) x else y
  pure def after(st: St, x: int): List[int] = strm(st.s).cuts.select(k => k > x)
  pure def before(st: St, x: int): List[int] = strm(st.s).cuts.select(k => k < x)

  // the skb an event sends, (a, b); (-1, -1) = not enabled
  pure def seg(st: St, e: str): (int, int) = {
    val nx = after(st, st.c)
    val pv = before(st, st.c)
    val tot = strm(st.s).total
    if (e == "next") (if (nx.length() >= 1) (st.c, nx[0]) else (-1, -1))
    else if (e == "next2") (if (nx.length() >= 2) (st.c, nx[1]) else (-1, -1))
    else if (e == "big") (if (nx.length() >= 3) (st.c, tot) else (-1, -1))	// rest in one skb (GRO), only when it merges 3+ pieces
    else if (e == "dup") (if (pv.length() >= 1) (pv[pv.length() - 1], st.c) else (-1, -1))
    else if (e == "overlap") (if (st.acc and pv.length() >= 1 and nx.length() >= 1) (pv[pv.length() - 1], nx[0]) else (-1, -1))
    else if (e == "hole") (if (st.acc and nx.length() >= 2 and st.hi <= nx[0]) (nx[0], nx[1]) else (-1, -1))
    else (-1, -1)
  }
  pure val DATA = ["next", "next2", "big", "dup", "overlap", "hole"]
  pure val EVENTS = DATA.concat(["lost", "up", "down"])

  pure def isDrop(r: str): bool = r == "drop_notls" or r == "drop_name" or r == "drop_trunc" or r == "drop_ooo" or r == "drop_flow"

  // server TCP: an in-order skb advances rcv and pulls queued ranges; one past rcv is queued
  pure def deliver(st: St, a: int, b: int): St =
    if (a > st.rcv) { ...st, ooq: st.ooq.union(Set((a, b))) }
    else {
      val r1 = max(st.rcv, b)
      val r = range(0, 3).foldl(r1, (r, i) => st.ooq.fold(r, (x, q) => if (q._1 <= x) max(x, q._2) else x))
      { ...st, rcv: r, ooq: st.ooq.filter(q => q._2 > r) }
    }

  pure def obs(st: St, e: str, a: int, b: int, ctr: str, ev: List[Ev], drop: bool): Obs =
    { e: e, a: a, b: b, acc: st.acc, ctr: ctr, ev: ev, drop: drop, rcv: st.rcv, pend: st.pend, psegs: if (st.pend) st.segs else 0,
      plen: if (st.pend) st.len else 0, mode: st.mode }

  pure def named(st: St, n: int): bool = n >= strm(st.s).nameEnd

  // the listener judges the first data skb [a, b). One that does not start the stream (a retransmitted tail after a listener drop) is not a
  // TLS record: dropped in every mode (no cut point of either stream starts with 0x16, tests/fsm.py checks it)
  pure def listener(st: St, e: str, a: int, b: int): Step = {
    val n = min(b, WIN)
    if (a > 0) { st: st, ob: obs(st, e, a, b, "drop_notls", [(0, "drop_notls", 1, min(b - a, WIN))], true) }
    else if (named(st, n)) {
      val r = if (st.kind == "A") "pass_ok" else "drop_name"
      val st1 = if (r == "pass_ok") deliver({ ...st, acc: true }, a, b) else st
      { st: st1, ob: obs(st1, e, a, b, r, [(0, r, 1, n)], r != "pass_ok") }
    } else if (st.mode >= 1 and b >= WIN) {	// window full at once: the limit applies on the listener, no pending entry
      val r = if (st.mode >= 3) "drop_trunc" else "pass_trunc"
      val st1 = if (r == "pass_trunc") deliver({ ...st, acc: true }, a, b) else st
      { st: st1, ob: obs(st1, e, a, b, r, [(1, r, 1, n)], r == "drop_trunc") }
    } else {
      val st1 = deliver({ ...st, acc: true, pend: st.mode >= 1, exp: b, len: n, segs: 1, oset: false }, a, b)
      { st: st1, ob: obs(st1, e, a, b, "pass_trunc", [(0, "pass_trunc", 1, n)], false) }
    }
  }

  pure def passStep(e: str, a: int, b: int, st2: St, ctr: str, ev: List[Ev]): Step = {
    val s3 = deliver(st2, a, b)
    { st: s3, ob: obs(s3, e, a, b, ctr, ev, false) }
  }

  // a follow-up skb [a, b) on the accepted socket
  pure def follow(st: St, e: str, a: int, b: int): Step = {
    if (st.mode == 0 or st.flow == "pass") passStep(e, a, b, st, "pass_other", [])
    else if (st.flow == "deny") {
      // SPEC: shadow drops nothing, also for a flow denied earlier in mode >= 2 (a would-drop)
      if (st.mode >= 2) { st: st, ob: obs(st, e, a, b, "drop_flow", [(1, "drop_flow", 0, 0)], true) }
      else passStep(e, a, b, st, "drop_flow", [(1, "drop_flow", 0, 0)])
    }
    else if (not(st.pend)) passStep(e, a, b, { ...st, flow: "pass" }, "pass_other", [])
    else if (a > st.exp) {
      val ev = [(1, "drop_ooo", st.segs, st.len)]
      if (st.mode >= 2) { st: st, ob: obs(st, e, a, b, "drop_ooo", ev, true) }
      else passStep(e, a, b, { ...st, oset: true, olo: if (st.oset) min(st.olo, a) else a, ohi: if (st.oset) max(st.ohi, b) else b }, "drop_ooo", ev)
    }
    else if (b <= st.exp) passStep(e, a, b, st, "pass_other", [])
    else {
      // SPEC: every new byte of the skb is joined, up to the window
      val len = min(st.len + (b - st.exp), WIN)
      val segs = st.segs + 1
      val reached = st.oset and b >= st.olo
      val gap = reached and b < st.ohi
      val st1 = { ...st, exp: b, len: len, segs: segs, oset: st.oset and not(reached and b >= st.ohi) }
      val r = if (named(st, len)) (if (st.kind == "A") "pass_ok2" else "drop_name")
              else if (len >= WIN or segs >= MAXSEG) (if (st.mode >= 3) "drop_trunc" else "pass_trunc")
              else if (gap) "pass_ooo"
              else "pending"
      if (r == "pending") passStep(e, a, b, st1, "pass_trunc", [])
      else {
        val ev = [(1, r, segs, len)]
        val drop = isDrop(r) and st.mode >= 2
        val st2 = { ...st1, pend: false, flow: if (drop) "deny" else "pass", denyAt: if (drop) st.rcv else st.denyAt }
        if (drop) { st: st2, ob: obs(st2, e, a, b, r, ev, true) } else passStep(e, a, b, st2, r, ev)
      }
    }
  }

  pure def stepFn(st: St, e: str): Step =
    if (e == "lost") { val s1 = { ...st, pend: false } { st: s1, ob: obs(s1, e, -1, -1, "none", [], false) } }
    else if (e == "up" or e == "down") {
      val s1 = { ...st, mode: if (e == "up") st.mode + 1 else st.mode - 1, mchg: st.mchg + 1 }
      { st: s1, ob: obs(s1, e, -1, -1, "none", [], false) }
    } else {
      val ab = seg(st, e)
      val st0 = { ...st, c: if (e == "next" or e == "next2" or e == "big") ab._2 else st.c, hi: max(st.hi, ab._2) }
      if (st.acc) follow(st0, e, ab._1, ab._2) else listener(st0, e, ab._1, ab._2)
    }

  pure def canDo(st: St, e: str): bool =
    if (e == "lost") st.pend
    else if (e == "up") st.mchg == 0 and st.mode < 3 and st.acc
    else if (e == "down") st.mchg == 0 and st.mode > 0 and st.acc
    else if (not(st.acc) and e != "next" and e != "next2" and e != "big" and e != "dup") false
    else seg(st, e)._1 >= 0

  // ---------------- invariants (on one trace: list of steps) ----------------
  // mode <= 1 drops nothing on the split path (a name complete in the first skb is judged on the listener in every mode)
  pure def shadowDropsNothing(t: List[Step]): bool = t.foldl(true, (ok, x) => ok and (x.ob.mode >= 2 or not(x.ob.drop) or x.ob.ev.select(v => v._1 == 0).length() >= 1))
  // denied in mode >= 2: the server gets no byte it did not have before the deciding segment, while the mode stays >= 2
  pure def deniedNotServed(t: List[Step]): bool = t.foldl(true, (ok, x) => ok and (x.st.denyAt < 0 or x.st.mode < 2 or x.st.rcv <= x.st.denyAt))
  // no pending entry once the flow has a verdict or hit the limit
  pure def noPendAfterVerdict(t: List[Step]): bool = t.foldl(true, (ok, x) => ok and not(x.st.pend and x.st.flow != "none"))
  // every stage-1 verdict (counter other than pass_trunc/pass_other/none) has an event with that verdict
  pure def verdictHasEvent(t: List[Step]): bool = t.foldl(true, (ok, x) => ok and
    (x.ob.ctr == "pass_trunc" or x.ob.ctr == "pass_other" or x.ob.ctr == "none" or x.ob.ctr == "pass_ok" or x.ob.ctr == "drop_notls" or x.ob.ev.select(v => v._2 == x.ob.ctr).length() >= 1))

  // ---------------- enumeration ----------------
  pure def ext(t: List[Step]): Set[List[Step]] = {
    val last = t[t.length() - 1].st
    EVENTS.select(e => canDo(last, e)).foldl(Set(), (acc, e) => acc.union(Set(t.append(stepFn(last, e)))))
  }
  pure def roots: Set[List[Step]] = {
    val r1 = tuples(Set("A", "D"), 0.to(3)).map(p => (1, p._1, p._2))
    val r2 = 0.to(3).map(m => (2, "A", m))
    r1.union(r2).map(p => [{ st: init0(p._1, p._2, p._3), ob: obs(init0(p._1, p._2, p._3), "init", -1, -1, "none", [], false) }])
  }
  // every trace of exactly D events (shorter ones are prefixes and are checked after every step anyway), plus dead ends
  pure def traces(D: int): Set[List[Step]] =
    range(0, D).foldl(roots, (ts, i) => ts.fold(Set(), (acc, t) => { val x = ext(t) acc.union(if (x.size() == 0) Set(t) else x) }))

  // shadow == mode 2 on the same arrivals up to the first drop: replay the trace's data events from mode 2
  pure def replay(t: List[Step], m: int): List[Step] =
    t.slice(1, t.length()).foldl([{ st: { ...t[0].st, mode: m }, ob: t[0].ob }], (acc, x) => acc.append(stepFn(acc[acc.length() - 1].st, x.ob.e)))
  pure def sameUpToFirstDrop(t1: List[Step], t2: List[Step]): bool =
    range(1, t2.length()).foldl((true, false), (r, i) =>
      if (r._2) r else (r._1 and t1[i].ob.ctr == t2[i].ob.ctr and t1[i].ob.ev == t2[i].ob.ev, t2[i].ob.drop))._1
  pure def shadowEqualsEnforce(t: List[Step]): bool =
    t[0].st.mode != 1 or t.foldl(false, (c, x) => c or x.ob.e == "up" or x.ob.e == "down") or sameUpToFirstDrop(t, replay(t, 2))

  pure def allInv(t: List[Step]): bool =
    shadowDropsNothing(t) and deniedNotServed(t) and noPendAfterVerdict(t) and verdictHasEvent(t) and shadowEqualsEnforce(t)

  // ---------------- state machine for quint run: the whole trace set is the state ----------------
  const DEPTH: int
  var traceSet: Set[List[Step]]
  action init = traceSet' = traces(DEPTH)
  action step = traceSet' = traceSet
  val inv = traceSet.forall(t => allInv(t))
  val invShadow = traceSet.forall(t => shadowDropsNothing(t))
  val invDenied = traceSet.forall(t => deniedNotServed(t))
  val invPend = traceSet.forall(t => noPendAfterVerdict(t))
  val invEvent = traceSet.forall(t => verdictHasEvent(t))
  val invEquiv = traceSet.forall(t => shadowEqualsEnforce(t))

  // ---------------- witnesses ----------------
  pure def play(s: int, k: str, m: int, es: List[str]): List[Step] =
    es.foldl([{ st: init0(s, k, m), ob: obs(init0(s, k, m), "init", -1, -1, "none", [], false) }], (acc, e) => acc.append(stepFn(acc[acc.length() - 1].st, e)))
  pure def lastOb(t: List[Step]): Obs = t[t.length() - 1].ob
  pure val wNameSeg4 = play(1, "D", 2, ["next", "next", "next", "big"])
  pure val wLimitSeg5 = play(1, "D", 3, ["next", "next", "next", "next"])
  pure val wOneSkbOverWin = play(2, "A", 3, ["big"])
  pure val wHoleM1 = play(1, "D", 1, ["next", "next", "hole", "next"])
  pure val wHoleM2 = play(1, "D", 2, ["next", "next", "hole", "next"])
  pure val wModeUpPending = play(1, "D", 1, ["next", "up", "big"])
}

module hostgateTest {
  import hostgate.* from "./hostgate"
  run nameInSeg4Test = assert(lastOb(wNameSeg4).ev == [(1, "drop_name", 4, 1838)] and lastOb(wNameSeg4).drop)
  run limitAtSeg4Test = assert(lastOb(wLimitSeg5).ev == [(1, "drop_trunc", 4, 1600)] and lastOb(wLimitSeg5).drop)
  run oneSkbOverWinTest = assert(lastOb(wOneSkbOverWin).ev == [(1, "drop_trunc", 1, 4096)] and not(lastOb(wOneSkbOverWin).pend))
  run holeM1Test = assert(wHoleM1[3].ob.ev == [(1, "drop_ooo", 2, 800)] and not(wHoleM1[3].ob.drop) and lastOb(wHoleM1).ctr == "pass_ooo")
  run holeM2Test = assert(wHoleM2[3].ob.ev == [(1, "drop_ooo", 2, 800)] and wHoleM2[3].ob.drop and lastOb(wHoleM2).ctr == "pass_trunc")
  run modeUpTest = assert(lastOb(wModeUpPending).ev == [(1, "drop_name", 2, 1838)] and lastOb(wModeUpPending).drop and lastOb(wModeUpPending).rcv == 400)
}

// all traces of 3 / 4 events (quint run ... --main depth4 --max-steps 0 --invariant inv --out-itf F)
module depth3 { import hostgate(DEPTH = 3).* from "./hostgate" }
module depth4 { import hostgate(DEPTH = 4).* from "./hostgate" }
// the named witnesses as one state, for export.py
module witnesses {
  import hostgate(DEPTH = 0).* from "./hostgate"
  var wit: str -> List[Step]
  action winit = wit' = Map("wNameSeg4" -> wNameSeg4, "wLimitSeg5" -> wLimitSeg5, "wOneSkbOverWin" -> wOneSkbOverWin,
                           "wHoleM1" -> wHoleM1, "wHoleM2" -> wHoleM2, "wModeUpPending" -> wModeUpPending)
  action wstep = wit' = wit
}
