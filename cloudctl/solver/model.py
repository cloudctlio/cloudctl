"""Generic core: named facts as solver constraints.

Every fact the diagnosis may hand back has a name and a tracking literal. A fact pinned
to its observed value is `Implies(lit, var == value)`; dropping the literal frees the var,
which is how the solver asks "what if this setting were different?".

Kinds:
  setting   - a cloud setting; may appear in a cause and may be changed by a fix
  code      - what the function's code does; appears in proofs, never "fixed"
  measured  - a metric range (rate, duration); appears in proofs, never "fixed"
  declared  - a target the team states (e.g. orders finish within 60 s)

Nothing here knows about AWS.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import z3


@dataclass
class Fact:
    name: str
    kind: str
    value: object
    iac: str | None
    lit: z3.BoolRef
    var: object = None
    subs: dict = field(default_factory=dict)
    shown: str = ""
    src: tuple | None = None   # (resource address, attribute path...) for counterfactual re-solves

    @property
    def relaxable(self) -> bool:
        return self.kind == "setting"

    def describe(self) -> str:
        return f"{self.name} = {self.shown or self.value}"


class Facts:
    def __init__(self):
        self.by_name: dict[str, Fact] = {}
        self.by_lit: dict[str, Fact] = {}
        self.hard: list = []          # structure constraints (always true)
        self.pins: list = []          # Implies(lit, ...) constraints

    def _new(self, name, kind, value, iac, shown=""):
        if name in self.by_name:
            raise ValueError(f"duplicate fact {name}")
        lit = z3.Bool(f"@{name}")
        f = Fact(name, kind, value, iac, lit, shown=shown)
        self.by_name[name] = f
        self.by_lit[str(lit)] = f
        return f

    def boolean(self, name, value: bool, iac=None, kind="setting"):
        f = self._new(name, kind, value, iac)
        f.var = z3.Bool(name)
        self.pins.append(z3.Implies(f.lit, f.var == value))
        return f.var

    def number(self, name, value: float, iac=None, kind="setting", lo=None, hi=None):
        f = self._new(name, kind, value, iac)
        f.var = z3.Real(name)
        if lo is not None:
            self.hard.append(f.var >= lo)
        if hi is not None:
            self.hard.append(f.var <= hi)
        self.pins.append(z3.Implies(f.lit, f.var == value))
        return f.var

    def interval(self, name, lo: float, hi: float, kind="measured"):
        """A measured range: the solver may pick any value in it, so a proof holds for all of them."""
        f = self._new(name, kind, (lo, hi), None, shown=f"{lo:g}..{hi:g}")
        f.var = z3.Real(name)
        self.pins.append(z3.Implies(f.lit, z3.And(f.var >= lo, f.var <= hi)))
        return f.var

    def ref(self, name, observed: str | None, candidates: list[str], iac=None, kind="setting", shown=""):
        """A setting that names another resource. -1 means it names nothing that exists."""
        idx = candidates.index(observed) if observed in candidates else -1
        f = self._new(name, kind, observed, iac, shown=shown or (observed if observed else "(nothing)"))
        f.var = z3.Int(name)
        f.subs["_cands"] = candidates
        self.hard.append(z3.And(f.var >= -1, f.var < len(candidates)))
        self.pins.append(z3.Implies(f.lit, f.var == idx))
        return f.var

    def is_(self, name: str, candidate: str):
        f = self.by_name[name]
        c = f.subs["_cands"]
        return f.var == c.index(candidate) if candidate in c else z3.BoolVal(False)

    def sub(self, name: str, key, value: bool):
        """A derived true/false fact computed in Python from fact `name` (e.g. 'this policy
        statement matches this request'). Free when `name` is relaxed."""
        f = self.by_name[name]
        if key not in f.subs:
            b = z3.Bool(f"{name}~{key}")
            f.subs[key] = b
            self.pins.append(z3.Implies(f.lit, b == value))
        return f.subs[key]

    def lits(self, kinds=None):
        return [f.lit for f in self.by_name.values() if kinds is None or f.kind in kinds]

    def fact_of(self, lit) -> Fact:
        return self.by_lit[str(lit)]
