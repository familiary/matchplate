#!/usr/bin/env python3
"""Break MCRIT's top-score ties with call-graph, layout and neighbour-name context.

    rerank.py DUMP OUT [--variant names@ties|calls+layout@ties]

A post-processing step after MCRIT matching; stock MCRIT is untouched. It only ever chooses
among the candidates MCRIT tied at the TOP raw score for a function, so it never overrules a
higher score, and whether a function is identified (precision) cannot change -- only which of
the equally-scored candidates names it.

Input is a candidate dump (`verify_precision.py --dump-candidates`): per sample function the
MCRIT candidates [ref_sample_id, ref_function_id, ref_offset, score, flags], the names of the
reference functions, the funclet -> parent map, and the reference binaries' paths (their
unfiltered SMDA caches sit at <path>.smda.gz). Output, per sample offset: the pick, the
baseline pick it replaces, the names of every candidate tied at the top score
(`alternatives`), so a consumer can show the ambiguity instead of hiding it, and `low_confidence`
(the boilerplate tier: a trait-method name on a body of <= 40 instructions).

Variants (both measured, docs/EVALUATION.md):
  calls+layout@ties  per reference binary, add call-graph context (how well the function's
                     callees/callers match the candidate's, on MCRIT MinHash) and layout context
                     (address neighbours, gated by layout_agreement) to the candidates' scores;
                     switch only to a candidate tied at the top raw score.
  names@ties         (default) among the top ties, prefer the candidate whose callees' and
                     callers' NAMES in its own reference overlap most with the names of the
                     baseline picks of the sample function's callees/callers; a vote of 0 or a
                     tie in votes falls back to calls+layout@ties.
ripgrep / hyperfine, full names correct: baseline 4,763 / 2,531; calls+layout@ties 5,186 /
2,629; names@ties 5,209 / 2,654 (hyperfine held out); crates unchanged or +/-1.

Vendored from pcodesig's re-ranking functions, reduced to the two production variants with the
parameters they were measured at.
"""
import argparse
import gzip
import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path

import numpy as np

# Parameters exactly as measured; changing any of them voids the
# published numbers.
GUARD = 0.05            # layout_agreement below this: no layout context for that reference
WINDOW = 8              # layout neighbours +-8
LAYOUT_WEIGHT = 2.0
CALL_WEIGHT = 1.0
TOP_K = 20
MARGIN = 0.05           # rows whose best leads the runner-up by this are not re-ranked
VARIANTS = ("names@ties", "calls+layout@ties")

# Confidence tier: a label whose name is a trait method
# (derive/fmt/serde boilerplate) on a body of at most 40 instructions holds 47% of our own-code
# false positives at 3.4% FP, against 0.53% elsewhere. Reported, never filtered.
LOW_CONF_TRAIT = re.compile(r"^(fmt|clone|default|eq|ne|cmp|partial_cmp|hash|deserialize|serialize|"
                            r"visit_\w+|expecting|from_str|drop|call_once)$")
LOW_CONF_MAX_INS = 40


def _last_segment(s: str) -> str:
    for _ in range(3):
        s = re.sub(r"<[^<>]*>", "", s)
    return s.rstrip(":").split("::")[-1].strip() if s else ""


def low_confidence(name: str | None, n_instructions: int | None) -> bool:
    if not name or not n_instructions or n_instructions > LOW_CONF_MAX_INS:
        return False
    try:
        from merge import demangle
        d = demangle(name) or name
    except Exception:  # noqa: BLE001 -- the flag must never break the step
        d = name
    return bool(LOW_CONF_TRAIT.match(_last_segment(d)))


# ------------------------------------------------------------------ pcodesig.evaluate (vendored)
CallGraph = list[tuple[list[int], list[int]]]  # per row/column index: (callees, callers)


def layout_context(source: np.ndarray, window: int) -> np.ndarray:
    """1/|d|-weighted mean of source[i+d, j+d] for 0 < |d| <= window, for every (i, j)."""
    n, m = source.shape
    context = np.zeros_like(source)
    total = 0.0
    for d in range(1, window + 1):
        w = 1.0 / d
        total += 2 * w
        context[: n - d, : m - d] += w * source[d:, d:]
        context[d:, d:] += w * source[: n - d, : m - d]
    return context / total


def _boost_top_k(scores: np.ndarray, context_of: Callable[[np.ndarray, np.ndarray], np.ndarray],
                 *, weight: float, top_k: int, margin: float | None) -> np.ndarray:
    """Add weight x context to each row's top-k candidates. Rows whose best leads the second by
    `margin` keep their order, but their best still gets its boost (one score scale). Negative
    scores mark non-candidates and are never boosted."""
    _, m = scores.shape
    k = min(top_k, m)
    active = np.flatnonzero(scores.max(axis=1) >= 0)
    reranked = scores.copy()
    if not len(active):
        return reranked
    scores = scores[active]
    top = np.argpartition(-scores, k - 1, axis=1)[:, :k]
    rows = active[:, None]
    boost = weight * context_of(rows, top)
    if margin is not None and m > 1:
        two = -np.partition(-scores, 1, axis=1)[:, :2]
        confident = (two[:, 0] - two[:, 1]) >= margin
        local = np.arange(len(active))[:, None]
        keep = scores[local, top] == two[:, :1]
        boost[confident[:, None] & ~keep] = 0.0
    boost[scores[np.arange(len(active))[:, None], top] < 0] = 0.0
    reranked[rows, top] += boost
    return reranked


def call_graph(callees: dict[int, Iterable[int]], order: list[int]) -> CallGraph:
    """Callee and caller indices per function of `order`, dropping targets outside it."""
    index = {a: i for i, a in enumerate(order)}
    graph: CallGraph = [([], []) for _ in order]
    for a, targets in callees.items():
        if a not in index:
            continue
        for t in set(targets):
            if t in index and t != a:
                graph[index[a]][0].append(index[t])
                graph[index[t]][1].append(index[a])
    return graph


def call_context(source: np.ndarray, graph_a: CallGraph, graph_b: CallGraph,
                 rows: np.ndarray, top: np.ndarray) -> np.ndarray:
    """For each cell (i, j): how well A[i]'s callees and callers match B[j]'s. Per relation the
    best score of each neighbour among the other side's, both ways, summed and divided by the
    neighbour count on both sides (a missing or surplus neighbour counts as 0)."""
    out = np.zeros(top.shape, dtype=np.float32)
    for r, i in enumerate(rows[:, 0]):
        for c, j in enumerate(top[r]):
            total = count = 0.0
            for rel in (0, 1):
                u, v = graph_a[i][rel], graph_b[j][rel]
                count += len(u) + len(v)
                if u and v:
                    sub = source[np.ix_(u, v)]
                    total += float(sub.max(axis=1).sum() + sub.max(axis=0).sum())
            out[r, c] = total / count if count else 0.0
    return out


def rerank_by_calls(scores: np.ndarray, *, graph_a: CallGraph, graph_b: CallGraph,
                    weight: float, top_k: int, margin: float | None,
                    context_scores: np.ndarray, layout: dict | None) -> np.ndarray:
    """Call-graph context, plus layout context in the same pass when `layout` is given."""
    lctx = layout_context(context_scores, layout["window"]) if layout else None

    def context_of(rows: np.ndarray, top: np.ndarray) -> np.ndarray:
        ctx = call_context(context_scores, graph_a, graph_b, rows, top)
        if lctx is not None:
            ctx = ctx + (layout["weight"] / weight) * lctx[rows, top]
        return ctx

    return _boost_top_k(scores, context_of, weight=weight, top_k=top_k, margin=margin)


def layout_agreement(scores: np.ndarray, floor: float = 0.5) -> float:
    """Share of confident rows whose next row's best candidate is the next column: whether the
    two binaries share an order to take layout context from."""
    best = scores.argmax(axis=1)
    rows = np.flatnonzero(scores.max(axis=1)[:-1] >= floor)
    return float((best[rows + 1] == best[rows] + 1).mean()) if len(rows) else 0.0


# ---------------------------------------------------------------- pcodesig.smda_input (vendored)
def jump_thunks(report: dict) -> dict[int, int]:
    """Functions that only jump elsewhere -> their target (x86 `jmp imm`, ARM64 adrp/add/br)."""
    thunks = {}
    for addr, func in report["xcfg"].items():
        ins = [i for block in func["blocks"].values() for i in block]
        mnemonics = [i[2] for i in ins]
        if mnemonics in (["jmp"], ["b"]):
            operand = ins[0][3].lstrip("#")
            if re.fullmatch(r"0x[0-9a-f]+", operand):
                thunks[int(addr)] = int(operand, 16)
        elif mnemonics == ["adrp", "add", "br"]:
            page = re.fullmatch(r"(x\d+), #(0x[0-9a-f]+)", ins[0][3])
            off = re.fullmatch(r"(x\d+), (x\d+), #(0x[0-9a-f]+)", ins[1][3])
            if page and off and page[1] == off[1] == off[2] == ins[2][3]:
                thunks[int(addr)] = int(page[2], 16) + int(off[3], 16)
    return thunks


# ------------------------------------------------------------- matchplate adapter (vendored)
def load_smda(path: str | Path) -> dict:
    path = Path(path).expanduser()
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt") as fh:
        report = json.load(fh)
    version = report.get("smda_version")
    if version and not version.startswith("4.8"):
        raise ValueError(f"{path}: SMDA {version}, expected 4.8.x (refusing a stale cache)")
    return report


def minhashes(report: dict) -> dict[int, np.ndarray]:
    """MCRIT MinHash with MCRIT's default MinHashConfig / ShinglerConfig, per function offset."""
    from mcrit.config.MinHashConfig import MinHashConfig
    from mcrit.config.ShinglerConfig import ShinglerConfig
    from mcrit.minhash.MinHasher import MinHasher
    from smda.common.SmdaReport import SmdaReport

    hasher = MinHasher(MinHashConfig(), ShinglerConfig())
    return {f.offset: np.frombuffer(hasher.calculateMinHashFromStorage((0, f)).getMinHash(), np.uint8)
            for f in SmdaReport.fromDict(report).getFunctions() if hasher.isMinHashableFunction(f)}


def callees(report: dict) -> dict[int, list[int]]:
    thunks = jump_thunks(report)
    return {int(a): [thunks.get(t, t) for targets in f["outrefs"].values() for t in targets]
            for a, f in report["xcfg"].items()}


class Side:
    """One binary: MinHash matrix in offset order, call graph, names both ways."""

    def __init__(self, report: dict) -> None:
        sigs = minhashes(report)
        self.order = sorted(sigs)
        self.index = {a: i for i, a in enumerate(self.order)}
        self.sig = np.stack([sigs[a] for a in self.order]) if self.order else np.zeros((0, 64), np.uint8)
        cal = callees(report)
        self.graph = call_graph(cal, self.order)
        self.ninstr = {int(a): sum(len(b) for b in f["blocks"].values()) for a, f in report["xcfg"].items()}
        self.name = {int(a): f["metadata"].get("function_name") or None for a, f in report["xcfg"].items()}
        self.out = {a: set(t) for a, t in cal.items()}
        self.inc: dict[int, set[int]] = {}
        for a, targets in self.out.items():
            for t in targets:
                self.inc.setdefault(t, set()).add(a)

    def neighbour_names(self, off: int) -> tuple[set[str], set[str]]:
        def names(offs: set[int]) -> set[str]:
            return {n for o in offs if o != off and (n := self.name.get(o))}
        return names(self.out.get(off, set())), names(self.inc.get(off, set()))


def similarity(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    out = np.empty((len(a), len(b)), dtype=np.float32)
    for c in range(0, len(a), 256):
        out[c: c + 256] = (a[c: c + 256, None, :] == b[None]).mean(axis=2)
    return out


def _named(dump: dict, ref_fn: object) -> bool:
    return str(ref_fn) in dump.get("names", {})


def baseline_picks(dump: dict) -> dict[int, list]:
    """matchplate's own pick: among candidates tied at the top score, the first named one in
    dump order, else the first."""
    picks = {}
    for off_hex, cands in dump["functions"].items():
        if cands:
            top = max(c[3] for c in cands)
            tied = [c for c in cands if c[3] == top]
            ref_sample, ref_fn, ref_off, score, _ = next((c for c in tied if _named(dump, c[1])), tied[0])
            picks[int(off_hex, 16)] = [int(ref_sample), ref_fn, ref_off, score / 100.0]
    return picks


def calls_layout_ties(dump: dict, base: dict, sample: Side, sides: dict[str, Side]) -> dict[int, list]:
    """calls+layout re-ranking per reference, best over references (named preferred on ties),
    then kept only where the new pick is tied with the baseline at the top raw score."""
    fixed = {off for off, (rs, _, ro, _) in base.items()
             if str(rs) not in sides or off not in sample.index or ro not in sides[str(rs)].index}
    by_ref: dict[str, list[tuple[int, int, int, float]]] = {}
    for off_hex, cands in dump["functions"].items():
        off = int(off_hex, 16)
        if off in fixed:
            continue
        for ref_sample, ref_fn, ref_off, score, flags in cands:
            by_ref.setdefault(str(ref_sample), []).append(
                (off, ref_fn, ref_off, 1.0 if flags & 2 else score / 100.0))
    raw = {(int(k, 16), c[1]): c[3] for k, cands in dump["functions"].items() for c in cands}
    top_raw = {int(k, 16): max(c[3] for c in cands) for k, cands in dump["functions"].items() if cands}
    best: dict[int, tuple[float, list]] = {}
    for ref_sample, cands in by_ref.items():
        if ref_sample not in sides:
            continue
        side = sides[ref_sample]
        scores = similarity(sample.sig, side.sig)
        masked = np.full_like(scores, -1.0)
        ref_fn_of = {}
        for off, ref_fn, ref_off, value in cands:
            i, j = sample.index.get(off), side.index.get(ref_off)
            if i is None or j is None:
                continue
            if value > masked[i, j]:
                masked[i, j] = value
                ref_fn_of[(i, j)] = ref_fn
        layout_ok = layout_agreement(scores) >= GUARD
        m = rerank_by_calls(masked, graph_a=sample.graph, graph_b=side.graph, weight=CALL_WEIGHT,
                            top_k=TOP_K, margin=MARGIN, context_scores=scores,
                            layout={"window": WINDOW, "weight": LAYOUT_WEIGHT} if layout_ok else None)
        for i in np.flatnonzero(m.max(axis=1) >= 0):
            top = m[i].max()
            tied = np.flatnonzero(m[i] == top)
            j = int(next((t for t in tied if _named(dump, ref_fn_of[(i, int(t))])), tied[0]))
            off = sample.order[i]
            pick = [int(ref_sample), ref_fn_of[(i, j)], side.order[j], float(top)]
            prev = best.get(off)
            if prev is None or top > prev[0] or (
                    top == prev[0] and _named(dump, pick[1]) and not _named(dump, prev[1][1])):
                best[off] = (float(top), pick)
    result = dict(base)
    result.update({off: pick for off, (_, pick) in best.items()})
    return {off: pick if raw.get((off, pick[1])) == top_raw.get(off) else base[off]
            for off, pick in result.items()}


def _as_pick(c: list) -> list:
    return [int(c[0]), c[1], c[2], c[3] / 100.0]


def _choose(tied: list[list], keys: list[tuple], default: list) -> list:
    """The unique best-keyed candidate if any key is positive; otherwise the fallback when it is
    among the best, else the first of them (or the fallback, with no evidence)."""
    best = max(keys)
    winners = [c for c, key in zip(tied, keys, strict=True) if key == best]
    evidence = any(x > 0 for x in best)
    if len(winners) == 1 and evidence:
        return _as_pick(winners[0])
    if any(int(c[0]) == int(default[0]) and c[1] == default[1] for c in winners):
        return default
    return _as_pick(winners[0]) if evidence else default


def names_ties(dump: dict, base: dict, fallback: dict, sample: Side, sides: dict[str, Side]) -> dict[int, list]:
    """Name votes among the top-raw ties; calls+layout@ties where the vote is 0 or tied."""
    def pick_names(offs: set[int]) -> set[str]:
        out = set()
        for o in offs:
            if o in base:
                p = base[o]
                side = sides.get(str(p[0]))
                if side and (n := side.name.get(int(p[2]))):
                    out.add(n)
        return out

    picks = dict(fallback)
    for k_hex, cands in dump["functions"].items():
        off = int(k_hex, 16)
        if off not in base or not cands:
            continue
        top = max(c[3] for c in cands)
        tied = [c for c in cands if c[3] == top]
        if len(tied) < 2:
            continue
        a_out = pick_names(sample.out.get(off, set()) - {off})
        a_in = pick_names(sample.inc.get(off, set()) - {off})
        votes = []
        for c in tied:
            side = sides.get(str(c[0]))
            c_out, c_in = side.neighbour_names(int(c[2])) if side else (set(), set())
            votes.append(len(a_out & c_out) + len(a_in & c_in))
        picks[off] = _choose(tied, [(v,) for v in votes], fallback[off])
    return picks


def rerank(dump: dict, variant: str = "names@ties") -> dict:
    """Picks per sample offset for `variant`, with the baseline pick and the tied-name set."""
    if variant not in VARIANTS:
        raise ValueError(f"variant must be one of {VARIANTS}")
    base = baseline_picks(dump)
    sample = Side(load_smda(dump["sample_smda"]))
    sides = {rid: Side(load_smda(str(r["path"]) + ".smda.gz"))
             for rid, r in dump["refs"].items() if r.get("path")}
    picks = calls_layout_ties(dump, base, sample, sides)
    if variant == "names@ties":
        picks = names_ties(dump, base, picks, sample, sides)
    parents = {int(k, 16): int(v, 16) for k, v in dump.get("funclet_parent", {}).items()}
    for funclet, parent in parents.items():
        if parent in picks:
            picks[funclet] = picks[parent]
    names = dump.get("names", {})
    out = {}
    for off, pick in sorted(picks.items()):
        cands = dump["functions"].get("0x%x" % parents.get(off, off)) or dump["functions"].get("0x%x" % off) or []
        top = max((c[3] for c in cands), default=None)
        alts = sorted({names[str(c[1])] for c in cands if c[3] == top and str(c[1]) in names})
        name = names.get(str(pick[1]))
        out["0x%x" % off] = {"pick": pick, "name": name,
                             "baseline": base.get(off) or base.get(parents.get(off, off)),
                             "alternatives": alts,
                             "low_confidence": low_confidence(name, sample.ninstr.get(off))}
    changed = sum(1 for off, p in picks.items() if off in base and p[:3] != base[off][:3])
    return {"variant": variant, "functions": out,
            "meta": {"functions": len(out), "changed_from_baseline": changed,
                     "low_confidence": sum(1 for r in out.values() if r["low_confidence"])}}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dump", type=Path, help="candidate dump (verify_precision.py --dump-candidates)")
    ap.add_argument("out", type=Path)
    ap.add_argument("--variant", default="names@ties", choices=VARIANTS)
    a = ap.parse_args()
    res = rerank(json.loads(a.dump.read_text()), a.variant)
    a.out.write_text(json.dumps(res))
    print(json.dumps(res["meta"]))


if __name__ == "__main__":
    main()
