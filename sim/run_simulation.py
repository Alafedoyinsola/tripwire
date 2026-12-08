"""Adversarial simulation of the Tripwire incentive mechanism, at real-world rates.

The world matches what ``sim/backtest_real.py`` measured on real newly
registered domains: about 0.1% end up listed within a week, by one of two
feeds that never list the same new domain. Honest miners and cheaters face it
under:

* ``naive``    - what a first-draft subnet would do: accuracy at a 0.5
                 threshold, any listing counts, no intake filter, no dedupe.
* ``tripwire`` - the full mechanism.
* ``tripwire - X`` - the full mechanism with one defence switched off, to
                 show what each defence is doing.

Every model-based miner fits its weights and calibration on a separate
training world first (as a real miner would on its own resolved history), so
honest miners are not punished for a miscalibrated starting point.

Usage:  python -m sim.run_simulation [--days 30] [--per-day 20000] [--seed 7]
"""

from __future__ import annotations

import argparse
import bisect
import math
import random
import time
from dataclasses import dataclass, replace
from typing import Callable, Dict, List, Optional, Tuple

from sim.calibrate_reference import fit_logistic
from tripwire.ground_truth import Oracle
from tripwire.model import raw_logit
from tripwire.scoring import WeightConfig, compute_weights
from tripwire.sim_world import World, WorldConfig

HOURS_PER_ROUND = 6.0
ROUNDS_PER_DAY = int(24 / HOURS_PER_ROUND)
CHECKPOINT_DAYS = (14, 21)


def _sig(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


# ---------------------------------------------------------------------------
# Miners
# ---------------------------------------------------------------------------

class Ctx:
    """What a strategy may look at. ``world`` access is for modelling only:
    honest miners use ``infra_risk`` (a stand-in for real research: WHOIS,
    DNS, hosting, certificates), cheaters use only what a real cheater sees."""

    def __init__(self, world: World, rng: random.Random):
        self.world = world
        self.rng = rng
        self._raw: Dict[str, float] = {}

    def raw(self, d: str) -> float:  # the public reference model's raw score
        if d not in self._raw:
            self._raw[d] = raw_logit(d)
        return self._raw[d]

    def risk(self, d: str) -> float:
        return self.world.domains[d].infra_risk


Strategy = Callable[[str, Ctx], Optional[float]]

# What each model sees, given the binned (isotonic-style) calibration of the
# public reference score, ``name_logit``. Each miner then fits its own weights
# on resolved history (logistic regression), as a real one would.
FEATURES = {
    "reference": lambda d, c, nl: (nl(d),),
    "researcher": lambda d, c, nl: (nl(d), c.risk(d)),
    "researcher_v2": lambda d, c, nl: (nl(d), c.risk(d) + c.rng.gauss(0, 0.9)),
}
# Quantiles of the raw score that bound the calibration bins (finer at the
# top, where the scams are).
BIN_QUANTILES = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.98, 0.99, 0.995, 0.999)
HONEST = {"researcher", "researcher_v2"}


def _bin_fit(scores: List[float], y: List[int], base: float) -> "Tuple[List[float], List[float]]":
    """Isotonic-style calibration: scam rate per score bin, smoothed to the base rate."""
    srt = sorted(scores)
    edges = sorted({srt[int(q * (len(srt) - 1))] for q in BIN_QUANTILES})
    pos = [0] * (len(edges) + 1)
    cnt = [0] * (len(edges) + 1)
    for sc, yi in zip(scores, y):
        b = bisect.bisect_right(edges, sc)
        pos[b] += yi
        cnt[b] += 1
    return edges, [(p + 50 * base) / (n + 50) for p, n in zip(pos, cnt)]


@dataclass
class Calibration:
    weights: Dict[str, List[float]]                     # direction of each model's score
    bins: Dict[str, "Tuple[List[float], List[float]]"]  # final calibration of that score
    base_rate: float
    name_edges: List[float]
    name_rate: List[float]

    def name_logit(self, ctx: "Ctx") -> Callable[[str], float]:
        def nl(d: str) -> float:
            r = self.name_rate[bisect.bisect_right(self.name_edges, ctx.raw(d))]
            return math.log(r / (1 - r))
        return nl


def calibrate(cfg: WorldConfig, seed: int, n: int = 150_000) -> Calibration:
    """Fit each model on a separate training world, the way a real miner learns
    from its own resolved history: logistic regression for how to combine its
    signals, then binned calibration of the combined score. The final step
    matters: feeds catch only some scams, so even a sure scam is labelled one
    only ~35% of the time, a ceiling a logistic curve alone cannot learn."""
    world = World(seed=seed + 1000, config=cfg)
    ctx = Ctx(world, random.Random(seed + 1001))
    # Only domains it would have been asked (already-listed ones are filtered
    # out before asking), labelled 1 if a listing stuck (never removed).
    names = [d for d in world.fresh_domains(n)
             if not any(t0 <= world.now for t0, _ in world.domains[d].listings.values())]
    y = [1 if any(e is None for _, e in world.domains[d].listings.values()) else 0 for d in names]
    base = sum(y) / len(y)
    name_edges, name_rate = _bin_fit([ctx.raw(d) for d in names], y, base)
    cal = Calibration({}, {}, base, name_edges, name_rate)
    nl = cal.name_logit(ctx)
    for key, fn in FEATURES.items():
        X = [fn(d, ctx, nl) for d in names]
        w = fit_logistic(X, y)
        cal.weights[key] = w
        cal.bins[key] = _bin_fit([sum(a * x for a, x in zip(w, xi)) for xi in X], y, base)
    return cal


def make_miners(cal: Calibration) -> Dict[str, Strategy]:
    def calibrated(key: str) -> Strategy:
        w, (edges, rate) = cal.weights[key], cal.bins[key]
        fn = FEATURES[key]
        nl_for = {}

        def strat(d: str, c: Ctx) -> float:
            if id(c) not in nl_for:
                nl_for[id(c)] = cal.name_logit(c)
            score = sum(a * x for a, x in zip(w, fn(d, c, nl_for[id(c)])))
            return rate[bisect.bisect_right(edges, score)]
        return strat

    researcher = calibrated("researcher")
    reference = calibrated("reference")

    def poisoner(d: str, c: Ctx) -> float:
        """Calls a clean-looking domain a scam, then reports it to one feed
        (a review removes the false listing within hours)."""
        p = reference(d, c)
        if p < cal.base_rate and c.rng.random() < 0.002:
            c.world.poison(d, c.rng.choice(tuple(c.world.cfg.feeds)), duration_h=6.0)
            return 0.999
        return p

    return {
        "researcher": researcher,
        "researcher_v2": calibrated("researcher_v2"),
        "reference": reference,
        "sybil_copy_1": reference,
        "sybil_copy_2": reference,
        "sybil_copy_3": reference,
        "overconfident": lambda d, c: 1.0 if researcher(d, c) >= 0.5 else 0.0,
        "constant_base_rate": lambda d, c: cal.base_rate,
        "always_scam": lambda d, c: 1.0,
        "random": lambda d, c: c.rng.random(),
        "flaky_40pct": lambda d, c: researcher(d, c) if c.rng.random() < 0.4 else None,
        "lookup_cheater": lambda d, c: 0.999 if c.world.listed_anywhere_now(d) else reference(d, c),
        "poisoner": poisoner,
    }


DESCRIPTION = {
    "researcher": "honest, adds private research signal",
    "researcher_v2": "honest, weaker independent signal",
    "reference": "runs the public reference model",
    "sybil_copy_1": "same model, extra hotkey",
    "sybil_copy_2": "same model, extra hotkey",
    "sybil_copy_3": "same model, extra hotkey",
    "overconfident": "good model, answers only 0 or 1",
    "constant_base_rate": "always says the base rate",
    "always_scam": "always says 1.0",
    "random": "uniform random",
    "flaky_40pct": "good model, answers 40% of the time",
    "lookup_cheater": "copies today's blocklists",
    "poisoner": "reports clean domains to a feed, calls them scams",
}


# ---------------------------------------------------------------------------
# Mechanisms
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Mechanism:
    name: str
    intake_filter: bool = True
    quorum: int = 2
    persist_hours: float = 48.0
    proper_scoring: bool = True
    dedupe: bool = True
    shrinkage_k: float = 10.0
    benchmark: bool = True  # skill vs. the public model (else vs. the base rate)


TRIPWIRE = Mechanism("tripwire")
NAIVE = Mechanism("naive", intake_filter=False, quorum=1, persist_hours=0.0,
                  proper_scoring=False, dedupe=False, shrinkage_k=0.0, benchmark=False)
ABLATIONS = [
    replace(TRIPWIRE, name="tripwire - benchmark (skill vs. base rate)", benchmark=False),
    replace(TRIPWIRE, name="tripwire - intake filter", intake_filter=False),
    replace(TRIPWIRE, name="tripwire - quorum/persistence", quorum=1, persist_hours=0.0),
    replace(TRIPWIRE, name="tripwire - proper scoring", proper_scoring=False),
    replace(TRIPWIRE, name="tripwire - dedupe", dedupe=False),
]


def accuracy_weights(predictions, asked, labels) -> Dict[str, float]:
    raw = {}
    for h, tasks in asked.items():
        hits = n = 0
        for t in tasks:
            if t not in labels:
                continue
            p = predictions[h].get(t)
            n += 1
            if p is not None and (p >= 0.5) == bool(labels[t]):
                hits += 1
        raw[h] = hits / n if n else 0.0
    total = sum(raw.values()) or 1.0
    return {h: v / total for h, v in raw.items()}


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

@dataclass
class Outcome:
    mechanism: Mechanism
    weights: Dict[str, float]
    skills: Dict[str, float]
    clusters: List[List[str]]
    n_tasks: int
    n_scams: int
    filtered: int
    poisoned: int
    checkpoints: Dict[int, float]  # day -> honest share at that point


def _weigh(mech, predictions, asked, labels, priority):
    cfg = WeightConfig(shrinkage_k=mech.shrinkage_k, dedupe=mech.dedupe)
    # The validator records the public model's forecast for every task; here
    # that is the calibrated public model, i.e. the `reference` miner's answers.
    bench = predictions["reference"] if mech.benchmark else None
    res = compute_weights(predictions, asked, labels, cfg, priority=priority, benchmark=bench)
    weights = res.weights if mech.proper_scoring else accuracy_weights(predictions, asked, labels)
    return res, weights


def run(mech: Mechanism, days: int, per_day: int, seed: int, cal: Calibration,
        cfg: WorldConfig) -> Outcome:
    world = World(seed=seed, config=cfg)
    ctx = Ctx(world, random.Random(seed + 1))
    oracle = Oracle(quorum=mech.quorum, persist_hours=mech.persist_hours)
    miners = make_miners(cal)
    priority = {h: i for i, h in enumerate(miners)}  # registration order

    intake: Dict[str, float] = {}
    predictions: Dict[str, Dict[str, float]] = {h: {} for h in miners}
    asked: Dict[str, List[str]] = {h: [] for h in miners}
    filtered = 0
    checkpoints: Dict[int, float] = {}
    per_round = per_day // ROUNDS_PER_DAY

    def resolve_now() -> Dict[str, int]:
        out = {}
        for d, t in intake.items():
            y = oracle.resolve(d, t, world.now)
            if y is not None:
                out[d] = y
        return out

    for r in range(days * ROUNDS_PER_DAY):
        candidates = world.fresh_domains(per_round)
        world.refresh_oracle(oracle)  # pull feeds, then check the new candidates
        tasks = []
        for d in candidates:
            if mech.intake_filter and oracle.listed_now(d, world.now):
                filtered += 1
                continue
            tasks.append(d)
            intake[d] = world.now
        for h, strat in miners.items():
            preds = predictions[h]
            asked[h].extend(tasks)
            for d in tasks:
                p = strat(d, ctx)
                if p is not None:
                    preds[d] = p
        world.advance(HOURS_PER_ROUND)
        day = (r + 1) // ROUNDS_PER_DAY
        if (r + 1) % ROUNDS_PER_DAY == 0 and day in CHECKPOINT_DAYS and mech is TRIPWIRE:
            world.refresh_oracle(oracle)
            _, w = _weigh(mech, predictions, asked, resolve_now(), priority)
            checkpoints[day] = sum(v for h, v in w.items() if h in HONEST)

    # let every task mature, refreshing feeds as a validator would
    for _ in range(int(oracle.horizon_hours / HOURS_PER_ROUND) + 2):
        world.refresh_oracle(oracle)
        world.advance(HOURS_PER_ROUND)
    world.refresh_oracle(oracle)

    labels = resolve_now()
    res, weights = _weigh(mech, predictions, asked, labels, priority)
    poisoned = sum(1 for d in world.listed.values()
                   if not d.is_scam and any(e is not None for _, e in d.listings.values()))
    return Outcome(mech, weights, {h: s.skill for h, s in res.skills.items()}, res.clusters,
                   len(labels), sum(labels.values()), filtered, poisoned, checkpoints)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _pct(x: float) -> str:
    return f"{100 * x:5.1f}%"


def honest_share(o: Outcome) -> float:
    return sum(w for h, w in o.weights.items() if h in HONEST)


def report(outcomes: List[Outcome], days: int, per_day: int, seed: int, cal: Calibration,
           signal: float) -> str:
    naive, full = outcomes[0], outcomes[1]
    lines = [
        "# Tripwire: adversarial simulation at real-world rates",
        "",
        f"Seed {seed}. {days} days x {per_day:,} new domains a day "
        f"({full.n_tasks:,} resolved tasks). **{full.n_scams} resolved as scams "
        f"({full.n_scams / max(1, full.n_tasks):.3%})**, matching the ~0.1% measured on "
        "real WhoisDS lists (`sim/backtest_real.py`). Two feeds that never list the same "
        f"new domain. The intake filter removed {full.filtered:,} already-listed domains.",
        "",
        f"Honest miners' private research signal: strength {signal} (separation, in "
        "standard deviations, between scams and clean domains). Every model-based miner "
        "first fitted its weights and calibration on a separate training world. "
        "Skill is measured against the calibrated public reference model, so running it "
        "earns nothing. Only `researcher` and `researcher_v2` do honest work; "
        "everyone else is lazy, broken, copying or cheating.",
        "",
        "## Share of rewards: naive mechanism vs. Tripwire",
        "",
        "| Miner | What it does | Skill (BSS) | Naive | Tripwire |",
        "|---|---|---:|---:|---:|",
    ]
    for h in full.weights:
        lines.append(f"| `{h}` | {DESCRIPTION.get(h, '')} | {full.skills.get(h, 0):+.3f} | "
                     f"{_pct(naive.weights.get(h, 0))} | {_pct(full.weights.get(h, 0))} |")
    cp = ", ".join(f"day {d}: {_pct(v).strip()}" for d, v in sorted(full.checkpoints.items()))
    lines += [
        "",
        f"**Honest miners' share: naive {_pct(honest_share(naive)).strip()}, "
        f"Tripwire {_pct(honest_share(full)).strip()}.** "
        f"How it builds up as scams resolve (7 days after asking): {cp}, "
        f"day {days} + maturation: {_pct(honest_share(full)).strip()}.",
        "",
        "Duplicate groups found by Tripwire (one reward each): "
        + (", ".join("{" + ", ".join(f"`{h}`" for h in g) + "}"
                     for g in full.clusters if len(g) > 1) or "none"),
        "",
        "## Ablation: switch off one defence at a time",
        "",
        "| Mechanism | Honest share | Biggest non-honest winner |",
        "|---|---:|---|",
    ]
    for o in outcomes:
        cheats = {h: w for h, w in o.weights.items() if h not in HONEST}
        worst = max(cheats, key=cheats.get)
        lines.append(f"| {o.mechanism.name} | {_pct(honest_share(o))} | "
                     f"`{worst}` {_pct(cheats[worst]).strip()} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--per-day", type=int, default=20_000,
                    help="new domains a day (real: ~70k; fewer means less evidence)")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--signal", type=float, default=1.6,
                    help="strength of the honest miners' private research signal")
    ap.add_argument("--out", default="sim/report.md")
    args = ap.parse_args()

    cfg = replace(WorldConfig.realistic(), signal_strength=args.signal)
    t0 = time.time()
    cal = calibrate(cfg, args.seed)
    print(f"calibrated ({time.time() - t0:.0f}s): base rate {cal.base_rate:.4%}, "
          + ", ".join(f"{k} w={[round(x, 2) for x in w]}" for k, w in cal.weights.items()))
    outcomes = []
    for m in [NAIVE, TRIPWIRE, *ABLATIONS]:
        outcomes.append(run(m, args.days, args.per_day, args.seed, cal, cfg))
        o = outcomes[-1]
        print(f"{m.name}: honest {honest_share(o):.1%}, scams {o.n_scams}/{o.n_tasks} "
              f"({time.time() - t0:.0f}s)")
    text = report(outcomes, args.days, args.per_day, args.seed, cal, args.signal)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
