"""analyze(): the whole Setting Provenance Graph pass.

  1. graph     IaC source changes since the healthy baseline (any tool) +
               live drift (any cloud) + who/what made each change
  2. claims    the diagnosis is linked to changes in the graph
  3. kernel    each claim is checked; harmless or late changes are refuted
  4. fixes     each verified claim gets a fix at its owning line, in the
               direction its provenance says"""

from __future__ import annotations

from pathlib import Path

from cloudctl.debug.spg import adapters as ad
from cloudctl.debug.spg import fixgen, history, ledger, live, refgraph
from cloudctl.debug.spg.model import IAC_CHANGE, VERIFIED, Delta, SPGResult
from cloudctl.debug.spg.signatures import SignatureModel
from cloudctl.debug.spg.source_diff import diff_sources, read_git, read_tree


def build_graph(iac_root: str | Path, baseline: str | Path | None = None, drift: list | None = None,
                events: list | None = None, adapters: list | None = None):
    """(deltas, notes, adapters, old_files, new_files)"""
    root = Path(iac_root).resolve()
    adapters = adapters if adapters is not None else ad.detect(root)
    notes: list[str] = []
    deltas: list[Delta] = []
    new_files = read_tree(root, adapters) if adapters else {}
    old_files: dict[str, str] = {}
    if baseline is not None and adapters:
        got, n, new_files = diff_sources(root, baseline, adapters)
        deltas += got
        notes += n
        b = Path(baseline)
        try:
            old_files = read_tree(b.resolve(), adapters) if b.is_dir() else read_git(root, str(baseline), adapters)
        except Exception:  # noqa: BLE001
            old_files = {}
    elif baseline is None:
        notes.append("no healthy baseline given, so IaC source changes are not in the graph")
    if not adapters:
        notes.append("no IaC tool recognised under the IaC root")
    for x in drift or []:
        if isinstance(x, Delta):
            deltas.append(x)
        elif isinstance(x, dict):
            deltas += live.from_diff_first([x])
    if events:
        history.attach(deltas, events, lambda a: [refgraph.short_name(a)])
    return deltas, notes, adapters, old_files, new_files


def _adapter_for(adapters: list, files: dict[str, str], d: Delta):
    if d.file:
        a = ad.for_file(adapters, d.file, files.get(d.file, ""))
        if a:
            return a
    for a in adapters:
        try:
            if a.locate(files, d.resources[0] if d.resources else d.address):
                return a
        except Exception:  # noqa: BLE001
            continue
    return adapters[0] if adapters else None


def analyze(iac_root: str | Path, diagnosis_text: str = "", symptom: str = "", baseline: str | Path | None = None,
            drift: list | None = None, events: list | None = None, onset: str | None = None,
            signatures: SignatureModel | None = None, adapters: list | None = None) -> SPGResult:
    deltas, notes, adapters, old_files, new_files = build_graph(iac_root, baseline, drift, events, adapters)
    res = SPGResult(deltas=deltas, notes=notes)
    if not deltas:
        res.notes.append("nothing changed since the healthy baseline and nothing drifted")
        return res
    decls = refgraph.declarations(adapters, new_files) if adapters else {}
    graph = refgraph.edges(decls) if decls else {}
    text = "\n".join(t for t in (diagnosis_text, symptom) if t)
    rtypes = {a: x.get("rtype", "") for a, x in decls.items()}
    claims, harmless = ledger.propose_claims(diagnosis_text or symptom, deltas, rtypes=rtypes)
    kernel = ledger.Kernel(deltas, graph, signatures, onset, ledger.entry_points(text, decls), decls)
    res.claims = claims
    proven = []
    for c in claims:
        v = kernel.check(c, text, harmless)
        res.verdicts.append(v)
        if v.status == VERIFIED:
            proven.append((c, kernel.by_id[c.delta_ids[0]]))
    done: set[tuple] = set()
    current = dict(new_files)
    for c, d in proven:
        # one source fix per block and file, so the patch applies as one edit
        key = (d.address, d.file) if d.introduced_by == IAC_CHANGE and d.file else (d.id,)
        if key in done:
            continue
        done.add(key)
        also = [x for _, x in proven if x is not d and (x.address, x.file) == key]
        fx = fixgen.compile_fix(c, d, _adapter_for(adapters, new_files, d), old_files, current, also)
        if fx.edit:
            current[fx.edit[0]] = fx.edit[2]   # later fixes in this file build on this one
        res.fixes.append(fx)
    named = {i for c in claims for i in c.delta_ids} | {d.id for d in harmless}
    res.unexplained = [d.short() for d in deltas if d.id not in named]
    for d in harmless:
        res.notes.append(f"set aside as harmless by the diagnosis: {d.short()}")
    return res
