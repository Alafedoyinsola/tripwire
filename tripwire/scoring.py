"""Tripwire incentive mechanism.

Everything that decides who gets paid lives here, in plain Python with no
dependencies, so it can be read, tested and simulated on its own.

The design in one paragraph
---------------------------
A miner is paid for *forecast skill*: how much better its probabilities are
than the boring forecast "every domain is a scam with probability = base rate".
Skill is measured with the Brier skill score, a strictly proper scoring rule,
so the only way to maximise expected reward is to report your true belief.
Lazy strategies (constant answer, always-scam, random) score <= 0 and are paid
nothing. Skill is shrunk towards zero until a miner has enough resolved
forecasts, so a lucky new hotkey cannot jump the queue. Miners whose answers
are near-identical are treated as one miner: only the group's best (or, on a
tie, earliest-registered) member is paid, so running copies of one model on
many hotkeys (Sybil farming) or cloning a top miner earns nothing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

P_MIN = 0.001
P_MAX = 0.999


def clip_probability(p: float) -> float:
    return min(P_MAX, max(P_MIN, float(p)))


# ---------------------------------------------------------------------------
# Per-miner skill
# ---------------------------------------------------------------------------


@dataclass
class MinerSkill:
    hotkey: str
    n_resolved: int          # resolved tasks this miner was asked about
    n_answered: int          # of those, how many it actually answered
    brier: float             # mean Brier score (missing answers = reference)
    skill: float             # Brier skill score vs. base-rate reference
    shrunk_skill: float      # skill after small-sample shrinkage


def brier_skill(
    predictions: Mapping[str, float],
    labels: Mapping[str, int],
    asked: Iterable[str],
    base_rate: float,
    shrinkage_k: float = 30.0,
    hotkey: str = "",
) -> MinerSkill:
    """Brier skill score of one miner over the resolved tasks it was asked.

    ``predictions``: task_id -> probability the miner gave (may be missing).
    ``labels``: task_id -> 0/1 ground truth (only resolved tasks).
    ``asked``: task ids this miner was queried on.
    A task the miner did not answer is scored as if it had given the reference
    forecast (``base_rate``), so silence earns exactly zero skill: no reward,
    but no way to farm reward by answering only the easy ones either.
    """
    b = min(P_MAX, max(P_MIN, base_rate))
    ref_brier = b * (1.0 - b)  # expected Brier of the constant base-rate forecast

    total = 0.0
    n = 0
    answered = 0
    for task_id in asked:
        if task_id not in labels:
            continue
        y = labels[task_id]
        if task_id in predictions:
            p = clip_probability(predictions[task_id])
            answered += 1
        else:
            p = b
        total += (p - y) ** 2
        n += 1

    if n == 0:
        return MinerSkill(hotkey, 0, 0, 0.0, 0.0, 0.0)

    brier = total / n
    # Use the *realised* reference Brier on these same tasks, not the
    # expectation, so a miner is compared with the base-rate forecast on
    # exactly the sample it faced.
    realised_ref = sum((b - labels[t]) ** 2 for t in asked if t in labels) / n
    ref = realised_ref if realised_ref > 0 else ref_brier
    skill = 1.0 - brier / ref
    shrunk = skill * n / (n + shrinkage_k)
    return MinerSkill(hotkey, n, answered, brier, skill, shrunk)


# ---------------------------------------------------------------------------
# Sybil / copy detection
# ---------------------------------------------------------------------------


def duplicate_clusters(
    answers: Mapping[str, Mapping[str, float]],
    tolerance: float = 0.02,
    min_overlap: int = 20,
    match_fraction: float = 0.95,
) -> List[List[str]]:
    """Group miners whose answers are near-identical.

    Two miners are linked when, over at least ``min_overlap`` shared tasks, at
    least ``match_fraction`` of their probabilities are within ``tolerance``.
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
            close = sum(1 for t in shared if abs(pa[t] - pb[t]) <= tolerance)
            if close / len(shared) >= match_fraction:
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
    shrinkage_k: float = 30.0      # pseudo-count for small-sample shrinkage
    sharpness: float = 2.0         # >1 rewards the best miners disproportionately
    dedupe: bool = True            # split reward among near-identical miners
    dup_tolerance: float = 0.02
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
) -> WeightResult:
    """Turn a window of forecasts + resolved labels into normalised weights.

    ``predictions``: hotkey -> {task_id: p}
    ``asked``: hotkey -> task ids it was queried on
    ``labels``: task_id -> 0/1, resolved tasks only
    ``priority``: hotkey -> registration block (lower = registered earlier),
    used only to break ties inside a duplicate group.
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
