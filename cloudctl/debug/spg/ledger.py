"""The claim ledger and its verifier kernel.

A claim names changes in the graph (Delta ids), never prose. Claims come from
a model's diagnosis (linked to deltas here) or straight from a model that was
shown the graph. The kernel then checks each claim against things cctl can
see for itself, and a fix is only compiled for a claim it could verify:

  exists        the change is in the graph (source diff or live drift)
  explain_away  the diagnosis itself calls this change harmless          -> refutes
  timing        the change landed before the symptom started            -> refutes if after
  path          the changed resource is on the failing path (references)
  signature     the error text fits this kind of setting (learned)"""

from __future__ import annotations

import re

from cloudctl.debug.spg import refgraph
from cloudctl.debug.spg.model import PARAM_PREFIXES, REFUTED, UNVERIFIED, VERIFIED, Claim, Delta, Verdict
from cloudctl.debug.spg.signatures import SignatureModel, setting_kind

_HARMLESS = re.compile(r"harmless|unrelated|red herring|not the cause|not related|benign|noise|cosmetic|"
                       r"handled|irrelevant|coincident|ignore", re.I)
_COMMON = set("https http com amazonaws amazonaws.com googleapis.com azure.com aws var prefix region data current account_id true false null none "
              "name arn url id the and value default resource resources string number".split())
_TYPE_WORDS = {
    "lambda": ["lambda", "function"], "function": ["function"], "dynamodb": ["dynamodb", "table"],
    "sqs": ["sqs", "queue"], "sns": ["sns", "topic"], "iam": ["iam", "role", "policy", "permission"],
    "role": ["role"], "policy": ["policy", "permission"], "cloudwatch_event": ["eventbridge", "rule", "event"],
    "event_rule": ["rule"], "route": ["route"], "stage": ["stage", "api"], "apigateway": ["api", "gateway"],
    "security_group": ["security", "group"], "egress": ["egress", "outbound"], "ingress": ["ingress", "inbound"],
    "ecs": ["ecs", "task", "service", "container"], "s3": ["s3", "bucket"], "bucket": ["bucket"],
    "notification": ["notification"], "alarm": ["alarm"], "ssm": ["ssm", "parameter"],
    "event_source_mapping": ["mapping", "trigger"], "log_group": ["log"], "storage": ["storage"],
    "sql": ["sql", "database"], "pubsub": ["pubsub", "topic"], "compute": ["compute", "instance"],
    "cloud_run": ["run", "service"], "servicebus": ["service bus", "queue"], "web": ["app", "web"],
}


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?;])\s+(?=[A-Z(\[])|\n+", text or "") if s.strip()]


def value_tokens(v) -> list[str]:
    """Distinctive words in a setting value: literal names, paths, patterns,
    not references to other declarations or interpolation."""
    if v is None:
        return []
    s = re.sub(r"\$\{[^}]*\}", " ", str(v))
    s = re.sub(r"\b(?:aws|azurerm|google|var|local|data|module)[._][\w.\[\]]+", " ", s)
    out = []
    for t in re.findall(r"[A-Za-z0-9][A-Za-z0-9_.:/*@-]*[A-Za-z0-9*]|[A-Za-z]{3,}", s):
        t = t.strip("-./:*")
        parts = [t] + ([p for p in re.split(r"://|/", t) if p and p != t] if ("/" in t) else [])
        if "." in t and not re.match(r"^[\d.:]+$", t) and "/" not in t:
            parts.append(t.split(".")[-1])
        for t in parts:
            _keep(t, out)
    return list(dict.fromkeys(out))


def _keep(t: str, out: list[str]) -> None:
    if True:
        lo = t.lower()
        if len(lo) < 3 or lo in _COMMON or lo.isdigit():
            return
        if re.fullmatch(r"[a-z]+", lo) and len(lo) < 4:
            return
        out.append(lo)


_REF = re.compile(r"\b(?:aws|azurerm|google|azapi)_([a-z0-9_]+)\.([A-Za-z0-9_-]+)(?:\.[\w\[\]\"]+)?")
_NUM = re.compile(r"^-?\d+(?:\.\d+)?$")
_GONE = re.compile(r"delet|remov|missing|gone|destroy|no longer|dropped", re.I)


def ref_names(v) -> list[str]:
    """Resources a value refers to (aws_dynamodb_table.catalog.arn -> catalog)."""
    if v is None:
        return []
    return [m.group(2).lower() for m in _REF.finditer(str(v)) if len(m.group(2)) >= 3]


def _num(v) -> str | None:
    s = str(v).strip().strip('"') if v is not None else ""
    if _NUM.match(s):
        return s
    nums = re.findall(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.])", s)
    return nums[0] if len(nums) == 1 else None


def _key_phrases(setting: str) -> list[str]:
    leaf = setting.split(".")[-1].strip("[]")
    words = [w for w in re.split(r"[_\-\s]+|(?<=[a-z])(?=[A-Z])", leaf) if w]
    out = [leaf.lower(), " ".join(w.lower() for w in words)]
    if len(words) > 1:
        out += [w.lower() for w in words if len(w) >= 5 and w.lower() not in ("seconds", "count")]
    return [o for o in dict.fromkeys(out) if o]


def _camel(s: str) -> list[str]:
    return [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", s or "")]


def _resource_words(address: str, rtype: str = "") -> tuple[str, list[str]]:
    """(name phrase, type words). CDK/Pulumi ids are split on case
    (WorkerTrigger -> 'worker trigger'); type words come from a Terraform
    type or a construct class (lambda_.EventSourceMapping -> event source mapping)."""
    raw = refgraph.short_name(address)
    name = " ".join(_camel(raw)) if re.search(r"[a-z][A-Z]", raw) else raw.lower()
    t = (address.split(".")[0] if "." in address and "/" not in address else "") + " " + (rtype or "")
    t = t.lower()
    tw: list[str] = []
    for k, words in _TYPE_WORDS.items():
        if k in t.replace(".", "_"):
            tw += words
    cls = (rtype or "").split(".")[-1]
    if cls and not cls.startswith("aws_"):
        tw += [w for w in _camel(cls) if len(w) >= 3 and w not in ("cfn",)]
    return name, list(dict.fromkeys(tw))


def _hit(text: str, phrase: str) -> bool:
    if not phrase:
        return False
    p = re.sub(r"(?:\\ |_|\\-)", r"[\\s_\\-]?", re.escape(phrase))
    return re.search(rf"(?<![a-z0-9]){p}(?![a-z0-9])", text, re.I) is not None


_UNIT = r"(?:\s?(?:s|ms|sec|secs|seconds?|minutes?|mi?b|gi?b))?"


def _bound(sentence: str, num: str, words: list[str]) -> str | None:
    """The word a bare number is written against in this sentence, if any:
    'TCP-80 egress', 'port 80', '3s timeout', 'timeout=3'. A number on its own
    says nothing about which setting it is, so it only counts this way."""
    n = re.escape(num)
    for w in words:
        ww = re.escape(w) + r"s?"
        if re.search(rf"(?<![\w.]){ww}[\s:=/_-]{{0,2}}{n}{_UNIT}(?![\w.])", sentence, re.I) or \
           re.search(rf"(?<![\w.]){n}{_UNIT}[\s:=/_-]{{0,2}}{ww}(?![\w])", sentence, re.I):
            return w
    return None


def link_text(text: str, deltas: list[Delta], rtypes: dict[str, str] | None = None) -> list[tuple[Delta, float, list[str], bool]]:
    """Score how strongly a diagnosis names each change. Returns (delta,
    score, reasons, called_harmless), best first. A value the change
    introduced counts most; the setting name next; the resource last."""
    sents = _sentences(text)
    out = []
    for d in deltas:
        score, why, harmless_hits, hits = 0.0, [], 0, 0

        def count(phrase: str, weight: float, label: str) -> None:
            nonlocal score, harmless_hits, hits
            in_s = [s for s in sents if _hit(s, phrase)]
            if not in_s:
                return
            hits += 1
            if all(_HARMLESS.search(s) for s in in_s):
                harmless_hits += 1
                return
            score += weight
            why.append(f"{label} '{phrase}'")

        vals = [t for t in value_tokens(d.after) if t not in value_tokens(d.before)] or value_tokens(d.after)
        for t in vals[:6]:
            count(t, 3.0, "names the new value")
        for t in [t for t in value_tokens(d.before) if t not in vals][:3]:
            count(t, 1.5, "names the old value")
        new_refs = [t for t in ref_names(d.after) if t not in ref_names(d.before)]
        for t in new_refs[:2]:
            count(t, 2.5, "names what it now points at")
        nb, na = _num(d.before), _num(d.after)
        if nb and na and any(_hit(x, nb) and _hit(x, na) for x in sents if not _HARMLESS.search(x)):
            score += 3.0
            why.append(f"names the change {nb} -> {na}")
        elif na and na != nb:
            # The new number alone ("Only TCP-80 egress exists"), written
            # against the setting or the kind of resource it belongs to.
            words = [w for ph in _key_phrases(d.setting) for w in ph.split() if len(w) >= 4]
            for r in d.resources or [d.address]:
                words += _resource_words(r, (rtypes or {}).get(r, ""))[1]
            words = list(dict.fromkeys(words))
            for x in sents:
                if _HARMLESS.search(x):
                    continue
                w = _bound(x, na, words)
                if w:
                    score += 2.5
                    why.append(f"names the new value {na} with '{w}'")
                    break
        if d.setting == "(resource)":
            _, tw = _resource_words(d.address, (rtypes or {}).get(d.address, ""))
            for w in tw:
                in_s = [x for x in sents if _hit(x, w)]
                if in_s:
                    score += 2.0 + (1.0 if any(_GONE.search(x) for x in in_s) else 0.0)
                    why.append(f"names the {w} that is gone")
                    break
        key = d.setting
        if d.address.startswith(PARAM_PREFIXES) and d.setting in ("default", "value", "(declaration)", ""):
            key = d.address.split(".", 1)[1]
        for ph in _key_phrases(key):
            count(ph, 2.0, "names the setting")
            if any(w.startswith("names the setting") for w in why):
                break
        for r in d.resources or [d.address]:
            name, tw = _resource_words(r, (rtypes or {}).get(r, ""))
            words = name.split()
            if _hit(text, name):
                count(name, 1.0, "names the resource")
            elif len(words) > 1 and all(_hit(text, w) for w in words):
                score += 0.7
                why.append(f"names '{name}' in parts")
            else:
                continue
            if any(_hit(text, w) for w in tw):
                score += 0.5
            break
        else:
            for r in d.resources or [d.address]:
                rt = (rtypes or {}).get(r, "")
                cls = _camel(rt.split(".")[-1]) if rt and not rt.startswith("aws_") else []
                if len(cls) >= 2 and _hit(text, " ".join(cls)):
                    score += 1.0
                    why.append(f"names the resource type '{' '.join(cls)}'")
                    break
        harmless = harmless_hits > 0 and score < 3.0
        out.append((d, score, why, harmless))
    return sorted(out, key=lambda x: -x[1])


def propose_claims(text: str, deltas: list[Delta], min_score: float = 2.0, keep: float = 0.4,
                   rtypes: dict[str, str] | None = None) -> tuple[list[Claim], list[Delta]]:
    """Claims the diagnosis makes: each change it names strongly enough
    becomes its own claim (a diagnosis may name two faults). Returns
    (claims, changes it called harmless)."""
    scored = link_text(text, deltas, rtypes)
    if not scored:
        return [], []
    top = max(s for _, s, _, h in scored if not h) if any(not h for _, _, _, h in scored) else 0.0
    claims, harmless = [], []
    for d, s, why, h in scored:
        if h:
            harmless.append(d)
            continue
        if s >= min_score and s >= keep * top:
            claims.append(Claim(statement=f"{d.short()}", delta_ids=[d.id], evidence=why,
                                proposer="linker", support=s))
    return claims, harmless


class Kernel:
    def __init__(self, deltas: list[Delta], graph: dict[str, set[str]] | None = None,
                 signatures: SignatureModel | None = None, onset: str | None = None,
                 entry_points: list[str] | None = None, decls: dict | None = None) -> None:
        self.by_id = {d.id: d for d in deltas}
        self.graph = graph or {}
        self.sig = signatures
        self.onset = onset
        self.entry = entry_points or []
        self.decls = decls or {}

    def check(self, claim: Claim, text: str, harmless: list[Delta]) -> Verdict:
        checks: list[dict] = []
        ds = [self.by_id.get(i) for i in claim.delta_ids]
        exist = all(ds)
        checks.append({"check": "exists", "ok": exist,
                       "why": "every change it names is in the graph" if exist else "names a change that isn't there"})
        if not exist:
            return Verdict(claim.id, REFUTED, checks)
        bad = [d for d in ds if d in harmless]
        checks.append({"check": "explain_away", "ok": not bad,
                       "why": "the diagnosis calls it harmless" if bad else "not called harmless"})
        for d in ds:
            if self.onset and d.when:
                ok = d.when <= self.onset
                checks.append({"check": "timing", "ok": ok,
                               "why": f"changed {d.when}, symptom from {self.onset}" + ("" if ok else ": after the symptom")})
            else:
                checks.append({"check": "timing", "ok": None, "why": "no change time or onset to compare"})
            if self.graph and self.entry:
                h = min((x for x in (refgraph.hops(self.graph, self.entry, r) for r in d.resources) if x is not None),
                        default=None)
                checks.append({"check": "path", "ok": True if h is not None else None,
                               "why": f"{h} reference hop(s) from what failed" if h is not None
                               else "not linked to what failed by any reference"})
            else:
                checks.append({"check": "path", "ok": None, "why": "no failing resource named"})
            if self.sig is not None:
                rtype = self.decls.get(d.resources[0] if d.resources else d.address, {}).get("rtype", "")
                kind = setting_kind(d.setting, d.address, rtype)
                agree = self.sig.agrees(text, kind)
                checks.append({"check": "signature", "ok": agree,
                               "why": f"error text {'fits' if agree else 'does not fit' if agree is False else 'says nothing learned about'} a {kind} setting"})
        if any(c["ok"] is False for c in checks if c["check"] in ("exists", "explain_away", "timing")):
            status = REFUTED
        elif any(c["ok"] is True for c in checks if c["check"] in ("path", "signature")) or claim.support >= 3.0:
            status = VERIFIED
        else:
            status = UNVERIFIED
        return Verdict(claim.id, status, checks)


def entry_points(text: str, decls: dict[str, dict]) -> list[str]:
    """Declared resources the symptom or diagnosis names (by name and type
    word), as places the failure was seen."""
    out = []
    for a in decls:
        if a.startswith(PARAM_PREFIXES + ("data.", "output")):
            continue
        name, tw = _resource_words(a, decls[a].get("rtype", ""))
        if len(name) >= 3 and _hit(text, name) and (not tw or any(_hit(text, w) for w in tw)):
            out.append(a)
    return out
