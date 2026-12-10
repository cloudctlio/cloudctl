"""Walk the flow map and find the first broken hop(s).

Two ways a failure travels, the same on every cloud:
  * downstream as silence: a broken hop sends nothing on, so what it feeds
    goes quiet. A quiet hop with a broken hop upstream is an effect.
  * upstream as errors: a caller sees its callee's error (an orchestrator
    fails because the step it called timed out). A failing hop whose
    downstream hop fails with the same kind of error is an effect.
Work piling up in a queue, or landing in its dead-letter queue, is put on the
queue's consumers: the queue is receiving; it's the consumer that stopped."""

from __future__ import annotations

from cloudctl.debug.trace.flowmap import QUEUE, FlowMap
from cloudctl.debug.trace.model import (
    BACKLOG,
    BAD,
    DEAD_LETTERS,
    FAILING,
    OK,
    QUIET,
    SPECIFIC,
    STALLED,
    UNKNOWN,
    HopState,
    Observation,
    Signal,
)
from cloudctl.debug.trace.signals import hop_state


def trace(fm: FlowMap, observations: dict[str, Observation]) -> tuple[dict[str, HopState], list[str]]:
    hops = list(dict.fromkeys(fm.hops() + [n for n in observations if n in fm.nodes or not fm.nodes]))
    states: dict[str, HopState] = {}
    for n in hops:
        st = hop_state(observations.get(n))
        st.node = n
        states[n] = st

    # queue backlog and dead letters belong to the queue's consumers
    dlq_source = {d: s for s, ds in fm.redrive.items() for d in ds}
    for q, st in list(states.items()):
        moved = [s for s in st.signals if s.kind in (BACKLOG, DEAD_LETTERS)]
        if not moved or (fm.role(q) != QUEUE and q not in dlq_source):
            continue
        src = dlq_source.get(q, q)
        consumers = fm.consumers(src)
        if not consumers:
            continue
        for c in consumers:
            cs = states.setdefault(c, HopState(node=c))
            for s in moved:
                cs.signals.append(Signal(s.kind, f"{s.detail} at {_short(q)}", s.count, s.first_seen, s.source))
            if cs.status in (OK, UNKNOWN, QUIET):
                cs.status = STALLED
            cs.why = "; ".join(x.detail for x in cs.signals[:3])
        st.signals = [s for s in st.signals if s.kind not in (BACKLOG, DEAD_LETTERS)]
        if st.status == STALLED and not st.signals:
            st.status = OK if q in fm.nodes else st.status
            st.why = "receiving work; its consumer is not keeping up"

    bad = {n for n, s in states.items() if s.status in BAD}
    for n in sorted(bad):
        st = states[n]
        if st.status in (QUIET, STALLED) and not (st.classes & SPECIFIC):
            ups = [u for u in fm.ancestors(n) if u in bad and states[u].status == FAILING]
            if ups and st.status == QUIET:
                st.caused_by_upstream = ups[0]
                continue
        if st.status == FAILING:
            mine = st.classes & SPECIFIC
            for d in _descendants(fm, n):
                ds = states.get(d)
                if ds and ds.status == FAILING and (ds.classes & SPECIFIC) and (not mine or mine & ds.classes):
                    st.caused_by_upstream = d       # the error came from the hop it calls
                    break
    broken = [n for n in hops if n in bad and not states[n].caused_by_upstream]
    return states, broken


def _descendants(fm: FlowMap, a: str, limit: int = 6) -> list[str]:
    out, stack = [], [(d, 1) for d in sorted(fm.downstream(a))]
    seen = set()
    while stack:
        n, depth = stack.pop(0)
        if n in seen or depth > limit:
            continue
        seen.add(n)
        out.append(n)
        stack.extend((d, depth + 1) for d in sorted(fm.downstream(n)))
    return out


def _short(a: str) -> str:
    import re  # noqa: PLC0415
    return re.split(r"[./:]", a)[-1]
