"""Settings changed in IaC source since the last healthy state, for every IaC
tool the adapters know.

The baseline is a directory (the IaC as it was when healthy) or a git revision
of the IaC repo, read with ``git ls-tree`` and ``git show`` (nothing is checked
out or changed). Every changed hunk becomes a Delta on the declaration that
owns it, with its setting path and line; a changed parameter, variable or
local also lists the resources that read it."""

from __future__ import annotations

import difflib
import re
import subprocess
from pathlib import Path

from cloudctl.debug.spg import adapters as ad
from cloudctl.debug.spg.model import IAC_CHANGE, Delta

_SKIP = {".terraform", ".git", "node_modules", "cdk.out", "cdktf.out", ".venv", "venv", "__pycache__",
         "dist", "build", "bin", "obj", "target", ".pulumi"}
_MAX_BYTES = 400_000


def _skip(rel: str) -> bool:
    parts = rel.split("/")
    return bool(set(parts[:-1]) & _SKIP) or any(p.startswith(".") for p in parts[:-1]) or "test" in parts[-1].lower()


def read_tree(root: Path, adapters: list) -> dict[str, str]:
    out = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if _skip(rel) or p.stat().st_size > _MAX_BYTES:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if ad.for_file(adapters, rel, text):
            out[rel] = text
    return out


def read_git(root: Path, rev: str, adapters: list) -> dict[str, str]:
    top = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                         capture_output=True, text=True, timeout=20, check=True).stdout.strip()
    prefix = Path(root).resolve().relative_to(Path(top).resolve()).as_posix()
    prefix = "" if prefix == "." else prefix + "/"
    names = subprocess.run(["git", "-C", top, "ls-tree", "-r", "--name-only", rev, "--", prefix or "."],
                           capture_output=True, text=True, timeout=30, check=True).stdout.split("\n")
    out = {}
    for name in names:
        if not name or not name.startswith(prefix):
            continue
        rel = name[len(prefix):]
        if _skip(rel):
            continue
        r = subprocess.run(["git", "-C", top, "show", f"{rev}:{name}"], capture_output=True, timeout=30)
        if r.returncode != 0 or len(r.stdout) > _MAX_BYTES:
            continue
        text = r.stdout.decode("utf-8", errors="replace")
        if ad.for_file(adapters, rel, text):
            out[rel] = text
    return out


def _hunks(old: str, new: str):
    a, b = old.split("\n"), new.split("\n")
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            yield a[i1:i2], b[j1:j2], i1 + 1, j1 + 1, j2


def diff_sources(root: str | Path, baseline: str | Path,
                 adapters: list | None = None) -> tuple[list[Delta], list[str], dict[str, str]]:
    """(deltas, notes, current files) for every IaC source change from baseline to root."""
    root = Path(root).resolve()
    adapters = adapters if adapters is not None else ad.detect(root)
    notes: list[str] = []
    if not adapters:
        return [], ["no IaC tool recognised under the IaC root"], {}
    new_files = read_tree(root, adapters)
    try:
        b = Path(baseline)
        old_files = read_tree(b.resolve(), adapters) if b.is_dir() else read_git(root, str(baseline), adapters)
    except Exception as exc:  # noqa: BLE001
        return [], [f"could not read the IaC baseline {baseline!s}: {type(exc).__name__}"], new_files
    deltas: list[Delta] = []
    for rel in sorted(set(old_files) | set(new_files)):
        old, new = old_files.get(rel, ""), new_files.get(rel, "")
        if old == new:
            continue
        adapter = ad.for_file(adapters, rel, new or old)
        if adapter is None:
            continue
        for before, after, a_line, b_line, _b_end in _hunks(old, new):
            got = _hunk_deltas(adapter, rel, old, new, before, after, a_line, b_line, new_files)
            if got is None:
                notes.append(f"{rel}:{b_line}: a change outside any declaration")
            deltas += got or []
    seen, out = set(), []
    for d in deltas:
        if d.id not in seen:
            seen.add(d.id)
            out.append(d)
    return out, notes, new_files


def _norm(line: str) -> str:
    return " ".join(line.split())


def _hunk_deltas(adapter, rel, old, new, before, after, a_line, b_line, new_files) -> list[Delta] | None:
    """One Delta per setting a hunk changes. Lines that only moved or were
    re-aligned are not changes; a hunk of nothing but those yields []."""
    nb, na = {_norm(x) for x in before}, {_norm(x) for x in after}
    groups: dict[tuple[str, str], dict] = {}
    order: list[tuple[str, str]] = []

    def add(owner, side: str, text: str, n: int) -> None:
        key = (owner.address, owner.setting)
        if key not in groups:
            groups[key] = {"owner": owner, "before": [], "after": [], "line": None, "old_line": n}
            order.append(key)
        groups[key][side].append(text)
        if side == "after" and groups[key]["line"] is None:
            groups[key]["line"] = n

    unowned = False
    for i, text in enumerate(before):
        if _norm(text) and _norm(text) not in na:
            o = adapter.owner_at(rel, old, a_line + i)
            if o:
                add(o, "before", text, a_line + i)
            else:
                unowned = True
    for i, text in enumerate(after):
        if _norm(text) and _norm(text) not in nb:
            o = adapter.owner_at(rel, new, b_line + i)
            if o:
                add(o, "after", text, b_line + i)
            else:
                unowned = True
    if not groups:
        return None if unowned else []
    order = _merge_blocks(groups, order)
    out = []
    for key in order:
        g = groups[key]
        o = g["owner"]
        affects: list[str] = []
        if o.kind in ("param", "local"):
            try:
                affects = adapter.readers(new_files, o.address)
            except Exception:  # noqa: BLE001
                affects = []
        line = g["line"] or max(b_line - 1, 1)
        out.append(Delta(address=o.address, setting=o.setting or "(declaration)",
                         before=value_of(g["before"]), after=value_of(g["after"]),
                         introduced_by=IAC_CHANGE, tool=adapter.tool, file=rel, line=line,
                         end_line=line + max(len(g["after"]) - 1, 0), affects=affects, source="source diff"))
    return out


_PUNCT = re.compile(r"^[\s{}\[\](),;]*$")
_KEYVAL = re.compile(r"""^\s*["']?[\w.$/@:-]+["']?\s*(?:=|:)\s*(.*?)\s*,?\s*$""")


def value_of(lines: list[str]):
    """The value a changed setting holds on one side: for a single `key = value`
    or `key: value` line just the value, otherwise the lines as written."""
    lines = [x for x in lines if not _PUNCT.match(x)]
    if not lines:
        return None
    if len(lines) == 1:
        m = _KEYVAL.match(lines[0])
        if m and m.group(1):
            return m.group(1).strip()
        return lines[0].strip()
    return "\n".join(x.rstrip() for x in lines).strip()


def _merge_blocks(groups: dict, order: list) -> list:
    """A whole nested block added or removed shows up as one group per key in
    it, plus lines of only brackets. Fold those into one change on the block."""
    by_addr: dict[str, list] = {}
    for k in order:
        by_addr.setdefault(k[0], []).append(k)
    for addr, keys in by_addr.items():
        punct = [k for k in keys if all(_PUNCT.match(x) for x in groups[k]["before"] + groups[k]["after"])]
        real = [k for k in keys if k not in punct]
        if real:
            for k in punct:
                tgt = groups[real[0]]
                tgt["before"] += groups[k]["before"]
                tgt["after"] += groups[k]["after"]
                order.remove(k)
                del groups[k]
        for side, other in (("before", "after"), ("after", "before")):
            one = [k for k in real if k in groups and groups[k][side] and not groups[k][other]]
            if len(one) < 2:
                continue
            paths = [k[1].split(".") for k in one]
            common = []
            for parts in zip(*paths):
                if len(set(parts)) != 1:
                    break
                common.append(parts[0])
            if not common:
                continue
            parent = ".".join(common)
            first = groups[one[0]]
            merged = {"owner": first["owner"], "before": [], "after": [], "line": None, "old_line": first["old_line"]}
            for k in one:
                merged["before"] += groups[k]["before"]
                merged["after"] += groups[k]["after"]
                merged["line"] = merged["line"] or groups[k]["line"]
            try:
                merged["owner"] = type(first["owner"])(**{**vars(first["owner"]), "setting": parent})
            except TypeError:
                pass
            pos = order.index(one[0])
            for k in one:
                order.remove(k)
                del groups[k]
            key = (addr, parent)
            groups[key] = merged
            order.insert(pos, key)
    return order
