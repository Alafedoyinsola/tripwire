"""Tripwire incentive mechanism.

Everything that decides who gets paid lives here, in plain Python with no
dependencies, so it can be read, tested and simulated on its own.

The design in one paragraph
---------------------------
A miner is paid for *forecast skill*: how much better its probabilities are
than a benchmark forecast. The live benchmark is the free public reference
model (``tripwire.model``), so a miner is paid only for what it adds: running
the public model, staying silent or answering lazily all score <= 0. Skill is
the Brier skill score against that benchmark. The benchmark is fixed before
anyone answers, so the rule stays strictly proper: the only way to maximise
expected reward is to report your true belief. Skill is shrunk towards zero until a miner has enough resolved
resolved scams, so a lucky new hotkey cannot jump the queue. Miners whose answers
are near-identical are treated as one miner: only the group's best (or, on a
tie, earliest-registered) member is paid, so running copies of one model on
many hotkeys (Sybil farming) or cloning a top miner earns nothing.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

# Real scam rates among new domains are ~0.1%, so calibrated answers go far
# below 0.001. Clip only to keep log-odds finite.
P_MIN = 1e-6
P_MAX = 1.0 - 1e-6


def clip_probability(p: float) -> float:
    return min(P_MAX, max(P_MIN, float(p)))


def logit(p: float) -> float:
    p = clip_probability(p)
    return math.log(p / (1.0 - p))


# ---------------------------------------------------------------------------
# Per-miner skill
# ---------------------------------------------------------------------------


@dataclass
class MinerSkill:
    hotkey: str
    n_resolved: int          # resolved tasks this miner was asked about
    n_answered: int          # of those, how many it actually answered
    n_positive: int          # of those, how many resolved as scams
    brier: float             # mean Brier score (missing answers = reference)
    skill: float             # Brier skill score vs. base-rate reference
    shrunk_skill: float      # skill after small-sample shrinkage


def brier_skill(
    predictions: Mapping[str, float],
    labels: Mapping[str, int],
    asked: Iterable[str],
    base_rate: float,
    shrinkage_k: float = 10.0,
    hotkey: str = "",
    benchmark: Optional[Mapping[str, float]] = None,
) -> MinerSkill:
    """Brier skill score of one miner over the resolved tasks it was asked.

    ``predictions``: task_id -> probability the miner gave (may be missing).
    ``labels``: task_id -> 0/1 ground truth (only resolved tasks).
    ``asked``: task ids this miner was queried on.
    ``benchmark``: task_id -> the benchmark forecast (the public reference
    model's). Tasks without one fall back to ``base_rate``.
    A task the miner did not answer is scored as if it had given the benchmark
    forecast, so silence earns exactly zero skill: no reward, but no way to
    farm reward by answering only the easy ones either.
    """
    b = min(P_MAX, max(P_MIN, base_rate))
    ref_brier = b * (1.0 - b)  # expected Brier of the constant base-rate forecast

    total = 0.0
    ref_total = 0.0
    n = 0
    answered = 0
    positives = 0
    for task_id in asked:
        if task_id not in labels:
            continue
        y = labels[task_id]
        positives += y
        ref_p = clip_probability(benchmark[task_id]) if benchmark and task_id in benchmark else b
        if task_id in predictions:
            p = clip_probability(predictions[task_id])
            answered += 1
        else:
            p = ref_p
        total += (p - y) ** 2
        ref_total += (ref_p - y) ** 2
        n += 1

    if n == 0:
        return MinerSkill(hotkey, 0, 0, 0, 0.0, 0.0, 0.0)

    brier = total / n
    # The benchmark's *realised* Brier on these same tasks, so a miner is
    # compared with the benchmark on exactly the sample it faced.
    realised_ref = ref_total / n
    ref = realised_ref if realised_ref > 0 else ref_brier
    skill = 1.0 - brier / ref
    # Evidence comes from the scams, not the tasks: with ~0.1% of new domains
    # turning out to be scams, 10,000 tasks can hold only a handful. Shrink
    # by the number of resolved scams the miner has been tested on.
    shrunk = skill * positives / (positives + shrinkage_k)
    return MinerSkill(hotkey, n, answered, positives, brier, skill, shrunk)


def recalibrate_benchmark(
    benchmark: Mapping[str, float], labels: Mapping[str, int], min_positives: int = 5
) -> Dict[str, float]:
    """Re-fit the benchmark's calibration (p' = sigmoid(a * logit(p) + b)) on
    resolved history, so it tracks today's scam rate.

    Without this, a stale benchmark that over- or under-states the current
    scam rate could be beaten by a lazy "always say the base rate" miner. No
    miner's answer enters the fit, so the scoring rule stays proper.
    """
    tasks = [t for t in labels if t in benchmark]
    if sum(labels[t] for t in tasks) < min_positives:
        return dict(benchmark)
    z = [logit(benchmark[t]) for t in tasks]
    y = [labels[t] for t in tasks]

    def nll(a: float, b: float) -> float:
        out = 0.0
        for zi, yi in zip(z, y):
            v = a * zi + b
            # log(1 + e^v) - y*v, computed stably
            out += (v if v > 0 else 0.0) + math.log1p(math.exp(-abs(v))) - yi * v
        return out

    base = sum(y) / len(y)
    a, b = 1.0, math.log(base / (1 - base)) - sum(z) / len(z)  # start at the base rate
    best = nll(a, b)
    for _ in range(100):  # damped Newton: a step must lower the loss, else halve it
        ga = gb = haa = hab = hbb = 0.0
        for zi, yi in zip(z, y):
            q = 1.0 / (1.0 + math.exp(-max(-35.0, min(35.0, a * zi + b))))
            r, w = q - yi, q * (1.0 - q)
            ga += r * zi
            gb += r
            haa += w * zi * zi
            hab += w * zi
            hbb += w
        det = haa * hbb - hab * hab
        if det <= 1e-12:
            break
        da, db = (hbb * ga - hab * gb) / det, (haa * gb - hab * ga) / det
        step = 1.0
        while step > 1e-6:
            na, nb = a - step * da, b - step * db
            cand = nll(na, nb)
            if cand <= best:
                break
            step /= 2
        else:
            break
        moved = abs(na - a) + abs(nb - b)
        a, b, best = na, nb, cand
        if moved < 1e-9:
            break

    def cal(p: float) -> float:
        zz = max(-35.0, min(35.0, a * logit(p) + b))
        return clip_probability(1.0 / (1.0 + math.exp(-zz)))

    return {t: cal(p) for t, p in benchmark.items()}


# ---------------------------------------------------------------------------
# Sybil / copy detection
# ---------------------------------------------------------------------------


def duplicate_clusters(
    answers: Mapping[str, Mapping[str, float]],
    tolerance: float = 0.15,
    min_overlap: int = 20,
    match_fraction: float = 0.95,
    max_compare: int = 5000,
) -> List[List[str]]:
    """Group miners whose answers are near-identical.

    Two miners are linked when, over at least ``min_overlap`` shared tasks, at
    least ``match_fraction`` of their answers are within ``tolerance`` in
    log-odds. Log-odds, not raw probability: at a 0.1% scam rate almost every
    honest answer is below 0.01, so a raw-probability tolerance would merge
    every independent miner, while 0.001 vs 0.004 is a real disagreement.
    At most ``max_compare`` shared tasks (an even spread) are compared.
    Linked miners are grouped transitively (union-find). Independent models
    never agree this closely on hundreds of fresh domains; copies always do.
    """
    hotkeys = sorted(answers)
    parent = {h: h for h in hotkeys}

    def find(h: str) -> str:
        while parent[h] != h:
            parent[h] = parent[parent[h]]
            h = parent[h]
        return h

    for i, a in enumerate(hotkeys):
        pa = answers[a]
        for b in hotkeys[i + 1:]:
            pb = answers[b]
            shared = pa.keys() & pb.keys()
            if len(shared) < min_overlap:
                continue
            sample = sorted(shared)
            if len(sample) > max_compare:
                step = len(sample) / max_compare
                sample = [sample[int(i * step)] for i in range(max_compare)]
            close = sum(1 for t in sample if abs(logit(pa[t]) - logit(pb[t])) <= tolerance)
            if close / len(sample) >= match_fraction:
                parent[find(a)] = find(b)

    groups: Dict[str, List[str]] = {}
    for h in hotkeys:
        groups.setdefault(find(h), []).append(h)
    return sorted(groups.values(), key=lambda g: (-len(g), g))


# ---------------------------------------------------------------------------
# Weights
# ---------------------------------------------------------------------------


@dataclass
class WeightConfig:
    shrinkage_k: float = 10.0      # pseudo-count of resolved scams for shrinkage
    sharpness: float = 2.0         # >1 rewards the best miners disproportionately
    dedupe: bool = True            # split reward among near-identical miners
    dup_tolerance: float = 0.15    # in log-odds
    dup_min_overlap: int = 20
    dup_match_fraction: float = 0.95


@dataclass
class WeightResult:
    weights: Dict[str, float]
    skills: Dict[str, MinerSkill]
    clusters: List[List[str]] = field(default_factory=list)


def compute_weights(
    predictions: Mapping[str, Mapping[str, float]],
    asked: Mapping[str, Sequence[str]],
    labels: Mapping[str, int],
    config: Optional[WeightConfig] = None,
    priority: Optional[Mapping[str, float]] = None,
    benchmark: Optional[Mapping[str, float]] = None,
) -> WeightResult:
    """Turn a window of forecasts + resolved labels into normalised weights.

    ``predictions``: hotkey -> {task_id: p}
    ``asked``: hotkey -> task ids it was queried on
    ``labels``: task_id -> 0/1, resolved tasks only
    ``priority``: hotkey -> registration block (lower = registered earlier),
    used only to break ties inside a duplicate group.
    ``benchmark``: task_id -> benchmark forecast (the public reference model);
    without it, skill is measured against the base rate.
    """
    cfg = config or WeightConfig()
    if labels:
        base_rate = sum(labels.values()) / len(labels)
    else:
        base_rate = 0.5

    skills: Dict[str, MinerSkill] = {}
    for hotkey in asked:
        skills[hotkey] = brier_skill(
            predictions.get(hotkey, {}),
            labels,
            asked[hotkey],
            base_rate,
            shrinkage_k=cfg.shrinkage_k,
            hotkey=hotkey,
            benchmark=benchmark,
        )

    raw = {h: max(0.0, s.shrunk_skill) ** cfg.sharpness for h, s in skills.items()}

    clusters: List[List[str]] = []
    if cfg.dedupe:
        resolved_answers = {
            h: {t: p for t, p in predictions.get(h, {}).items() if t in labels}
            for h in asked
        }
        clusters = duplicate_clusters(
            resolved_answers,
            tolerance=cfg.dup_tolerance,
            min_overlap=cfg.dup_min_overlap,
            match_fraction=cfg.dup_match_fraction,
        )
        # One reward per group, and it goes to the group's best member. Ties
        # go to the earliest-registered hotkey (lowest ``priority``), so a
        # copycat of a strong miner earns nothing and cannot dilute the
        # original, and extra Sybil hotkeys earn nothing at all.
        prio = priority or {}
        for group in clusters:
            if len(group) > 1:
                winner = min(
                    group,
                    key=lambda h: (-skills[h].shrunk_skill, prio.get(h, float("inf")), h),
                )
                for h in group:
                    if h != winner:
                        raw[h] = 0.0

    total = sum(raw.values())
    if total <= 0:
        weights = {h: 0.0 for h in asked}
    else:
        weights = {h: v / total for h, v in raw.items()}
    return WeightResult(weights=weights, skills=skills, clusters=clusters)


def expected_brier(p: float, q: float) -> float:
    """Expected Brier score of reporting ``p`` when the true probability is ``q``.

    Minimised exactly at p == q, which is what makes the rule *proper*.
    """
    return q * (1 - p) ** 2 + (1 - q) * p ** 2


def top_k(weights: Mapping[str, float], k: int = 5) -> List[Tuple[str, float]]:
    return sorted(weights.items(), key=lambda kv: -kv[1])[:k]
