"""Fault-learned signatures: which error text goes with which kind of setting.

Nothing here is written by hand about errors. The setting kinds come from the
shape of the setting path (a word list over key names, the same for every
cloud), and the link from error text to setting kind is learned from faults
cctl injected itself: each injection records the setting it changed and the
error text that followed. A small naive-Bayes model over word tokens is enough
to rank kinds and stays explainable (the words that drove each score are
returned)."""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

# Setting kinds, from the key names in a setting path or resource type.
KINDS = [
    ("permission", r"polic|statement|action|principal|permission|role|grant|acl|rbac|iam"),
    ("event_routing", r"event_?pattern|detail-?type|event_?source|source_?arn|trigger|notification|eventbridge|"
                      r"subscription|filter|rule\b|\bstate\b|enabled|schedule|route_?key|target"),
    ("network", r"route|cidr|port|security_?group|ingress|egress|subnet|vpc|firewall|nat|gateway_id|endpoint_?type|dns"),
    ("throttling", r"throttl|rate_?limit|burst|quota"),
    ("timeout", r"timeout|(?<![a-z])ttl|deadline|retention_?seconds|visibility"),
    ("capacity", r"concurren|memory|cpu|count|capacity|billing|size|throughput|replicas|instances|scale|sku|tier"),
    ("reference", r"name|url|arn|endpoint|table|queue|bucket|topic|param|secret|host|address|variables\."),
    ("observability", r"alarm|metric|dimension|log|retention|monitor|dashboard|tracing|alert"),
]
_KIND_RX = [(k, re.compile(rx, re.I)) for k, rx in KINDS]


def setting_kind(setting: str, address: str = "", rtype: str = "") -> str:
    """The first kind whose words appear in the setting path, else in the
    resource type/address."""
    leaf = re.split(r"[.\[]", setting or "")[-1] if setting else ""
    for text in (leaf, setting, rtype or address):
        for k, rx in _KIND_RX:
            if rx.search(text or ""):
                return k
    return "other"


_TOK = re.compile(r"[a-z][a-z0-9]{2,}")
_STOP = set("the and for with from that this was were are not has have had but all any its into been "
            "after before when then than more most some last few minutes minute ago today nobody "
            "anything still now since every each over just only".split())


def tokens(text: str) -> list[str]:
    return [t for t in _TOK.findall((text or "").lower()) if t not in _STOP]


class SignatureModel:
    def __init__(self) -> None:
        self.kind_n: Counter = Counter()
        self.tok: dict[str, Counter] = defaultdict(Counter)
        self.vocab: set[str] = set()

    # -- learning -----------------------------------------------------------
    def observe(self, kind: str, text: str) -> None:
        """One injected fault: the kind of setting changed and the error text seen."""
        toks = set(tokens(text))
        self.kind_n[kind] += 1
        self.tok[kind].update(toks)
        self.vocab |= toks

    # -- use ------------------------------------------------------------------
    def score(self, text: str) -> list[tuple[str, float, list[str]]]:
        """(kind, log-probability, words that pushed it up), best first. Empty
        when the model has seen nothing."""
        if not self.kind_n:
            return []
        toks = set(tokens(text)) & self.vocab
        total = sum(self.kind_n.values())
        out = []
        for k, n in self.kind_n.items():
            lp = math.log(n / total)
            why = []
            for t in toks:
                p = (self.tok[k][t] + 0.5) / (n + 1.0)
                q = (sum(self.tok[j][t] for j in self.kind_n) - self.tok[k][t] + 0.5) / (total - n + 1.0)
                lp += math.log(p)
                if p > 2 * q:
                    why.append(t)
            out.append((k, lp, sorted(why)))
        return sorted(out, key=lambda x: -x[1])

    def agrees(self, text: str, kind: str, top: int | None = None) -> bool | None:
        """True if kind is among the top kinds for the text, False if the model
        knows the kind and ranks it lower, None if it can't say."""
        ranked = self.score(text)
        if not ranked or kind not in self.kind_n or not (set(tokens(text)) & self.vocab):
            return None
        top = top or (1 if len(self.kind_n) <= 3 else 2)
        return kind in [k for k, _, _ in ranked[:top]]

    # -- storage ------------------------------------------------------------
    def to_dict(self) -> dict:
        return {"kinds": dict(self.kind_n), "tokens": {k: dict(v) for k, v in self.tok.items()}}

    @classmethod
    def from_dict(cls, d: dict) -> "SignatureModel":
        m = cls()
        m.kind_n = Counter(d.get("kinds") or {})
        for k, v in (d.get("tokens") or {}).items():
            m.tok[k] = Counter(v)
            m.vocab |= set(v)
        return m

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=1, sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "SignatureModel":
        try:
            return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return cls()


def learn_from_recordings(runs_dir: str | Path, model: SignatureModel | None = None) -> SignatureModel:
    """Learn from the eval harness's own recorded injections: each run dir
    with an injection record (inject.json: the settings changed) and captured
    error text (errors.txt, or the log lines in evidence.json)."""
    model = model or SignatureModel()
    for inj in sorted(Path(runs_dir).rglob("inject.json")):
        try:
            rec = json.loads(inj.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        text = ""
        for name in ("errors.txt", "evidence.json"):
            p = inj.parent / name
            if p.exists():
                text += p.read_text(encoding="utf-8", errors="replace")[:200_000]
        if not text.strip():
            continue
        for s in rec.get("settings") or []:
            model.observe(setting_kind(s.get("setting", ""), s.get("address", ""), s.get("rtype", "")), text)
    return model
