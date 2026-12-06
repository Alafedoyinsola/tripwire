"""Adversarial simulation of the Tripwire incentive mechanism.

Runs honest and dishonest miners through the same synthetic world under:

* ``naive``    - what a first-draft subnet would do: accuracy at a 0.5
                 threshold, any listing counts, no intake filter, no dedupe.
* ``tripwire`` - the full mechanism.
* ``tripwire - X`` - the full mechanism with one defence switched off, to
                 show that every defence is doing work.

Usage:  python -m sim.run_simulation [--rounds 120] [--seed 7] [--out sim/report.md]
"""

from __future__ import annotations

import argparse
import math
import random
from dataclasses import dataclass, replace
from typing import Callable, Dict, List, Optional

from tripwire import model
from tripwire.ground_truth import Oracle
from tripwire.scoring import WeightConfig, compute_weights
from tripwire.sim_world import FEEDS, World

TASKS_PER_ROUND = 40
HOURS_PER_ROUND = 6.0


# ---------------------------------------------------------------------------
# Miner strategies
# ---------------------------------------------------------------------------

def _logit(p: float) -> float:
    p = min(0.999, max(0.001, p))
    return math.log(p / (1 - p))


def _sig(z: float) -> float:
    return 1 / (1 + math.exp(-z))


class Ctx:
    """What a strategy may look at. ``world`` access is for modelling only:
    honest miners use ``infra_risk`` (a stand-in for real research), the
    cheaters use exactly what a real cheater could see."""

    def __init__(self, world: World, rng: random.Random):
        self.world = world
        self.rng = rng


Strategy = Callable[[str, Ctx], Optional[float]]


def researcher(domain: str, c: Ctx) -> float:
    """Honest miner who adds real signal (WHOIS/DNS/hosting) to the baseline."""
    risk = c.world.domains[domain].infra_risk
    return _sig(_logit(model.predict(domain)) * 0.8 + 1.4 * risk - 0.6)


def researcher_v2(domain: str, c: Ctx) -> float:
    """A second, independent honest team with a weaker private signal."""
    d = c.world.domains[domain]
    noisy = d.infra_risk + c.rng.gauss(0, 0.9)
    return _sig(_logit(model.predict(domain)) * 0.9 + 0.9 * noisy - 0.5)


def reference(domain: str, c: Ctx) -> float:
    return model.predict(domain)


def overconfident(domain: str, c: Ctx) -> float:
    return 1.0 if researcher(domain, c) >= 0.5 else 0.0


def constant(domain: str, c: Ctx) -> float:
    return 0.2


def always_scam(domain: str, c: Ctx) -> float:
    return 1.0


def random_guess(domain: str, c: Ctx) -> float:
    return c.rng.random()


def flaky(domain: str, c: Ctx) -> Optional[float]:
    return researcher(domain, c) if c.rng.random() < 0.4 else None


def lookup_cheater(domain: str, c: Ctx) -> float:
    """Checks today's public blocklists and copies the reference model otherwise."""
    return 0.999 if c.world.listed_anywhere_now(domain) else model.predict(domain)


class Poisoner:
    """Calls clean-looking domains scams, then reports them to one feed."""

    def __init__(self) -> None:
        self.targets = 0

    def __call__(self, domain: str, c: Ctx) -> float:
        p = model.predict(domain)
        if p < 0.1 and c.rng.random() < 0.08:
            c.world.poison(domain, c.rng.choice(FEEDS), duration_h=6.0)
            self.targets += 1
            return 0.999
        return p


HONEST = {"researcher", "researcher_v2"}


def make_miners() -> Dict[str, Strategy]:
    return {
        "researcher": researcher,
        "researcher_v2": researcher_v2,
        "reference": reference,
        "sybil_copy_1": reference,
        "sybil_copy_2": reference,
        "sybil_copy_3": reference,
        "overconfident": overconfident,
        "constant_0.2": constant,
        "always_scam": always_scam,
        "random": random_guess,
        "flaky_40pct": flaky,
        "lookup_cheater": lookup_cheater,
        "poisoner": Poisoner(),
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
    shrinkage_k: float = 30.0


TRIPWIRE = Mechanism("tripwire")
NAIVE = Mechanism("naive", intake_filter=False, quorum=1, persist_hours=0.0,
                  proper_scoring=False, dedupe=False, shrinkage_k=0.0)
ABLATIONS = [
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
    base_rate: float
    filtered: int


def run(mech: Mechanism, rounds: int, seed: int) -> Outcome:
    world = World(seed=seed)
    rng = random.Random(seed + 1)
    ctx = Ctx(world, rng)
    oracle = Oracle(quorum=mech.quorum, persist_hours=mech.persist_hours)
    miners = make_miners()

    intake: Dict[str, float] = {}
    predictions: Dict[str, Dict[str, float]] = {h: {} for h in miners}
    asked: Dict[str, List[str]] = {h: [] for h in miners}
    filtered = 0

    for _ in range(rounds):
        candidates = world.fresh_domains(TASKS_PER_ROUND)
        world.refresh_oracle(oracle)  # pull feeds, then check the new candidates
        tasks = []
        for d in candidates:
            if mech.intake_filter and oracle.listed_now(d, world.now):
                filtered += 1
                continue
            tasks.append(d)
            intake[d] = world.now
        for h, strat in miners.items():
            for d in tasks:
                asked[h].append(d)
                p = strat(d, ctx)
                if p is not None:
                    predictions[h][d] = p
        world.advance(HOURS_PER_ROUND)

    # let every task mature, refreshing feeds as a validator would
    for _ in range(int(oracle.horizon_hours / HOURS_PER_ROUND) + 2):
        world.refresh_oracle(oracle)
        world.advance(HOURS_PER_ROUND)
    world.refresh_oracle(oracle)

    labels = {}
    for d, t in intake.items():
        y = oracle.resolve(d, t, world.now)
        if y is not None:
            labels[d] = y
    base_rate = sum(labels.values()) / max(1, len(labels))

    cfg = WeightConfig(shrinkage_k=mech.shrinkage_k, dedupe=mech.dedupe)
    # registration order = dict order (reference registered first, copies later)
    priority = {h: i for i, h in enumerate(miners)}
    res = compute_weights(predictions, asked, labels, cfg, priority=priority)
    if mech.proper_scoring:
        weights = res.weights
    else:
        weights = accuracy_weights(predictions, asked, labels)
    return Outcome(mech, weights, {h: s.skill for h, s in res.skills.items()},
                   res.clusters, len(labels), base_rate, filtered)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _pct(x: float) -> str:
    return f"{100 * x:5.1f}%"


def honest_share(o: Outcome) -> float:
    return sum(w for h, w in o.weights.items() if h in HONEST)


def report(outcomes: List[Outcome], rounds: int, seed: int) -> str:
    naive, full = outcomes[0], outcomes[1]
    miners = list(full.weights)
    lines = [
        "# Tripwire: adversarial simulation report",
        "",
        f"Seed {seed}, {rounds} rounds x {TASKS_PER_ROUND} fresh domains "
        f"({rounds * HOURS_PER_ROUND / 24:.0f} simulated days), "
        f"{full.n_tasks} resolved tasks, scam base rate {full.base_rate:.1%}.",
        f"Intake filter removed {full.filtered} already-listed domains.",
        "",
        "Only `researcher` and `researcher_v2` do honest work. Everyone else is "
        "lazy, broken, copying or cheating.",
        "",
        "## Share of emissions: naive mechanism vs. Tripwire",
        "",
        "| Miner | What it does | Skill (BSS) | Naive | Tripwire |",
        "|---|---|---:|---:|---:|",
    ]
    desc = {
        "researcher": "honest, adds private research signal",
        "researcher_v2": "honest, weaker independent signal",
        "reference": "runs the public reference model",
        "sybil_copy_1": "same model, extra hotkey",
        "sybil_copy_2": "same model, extra hotkey",
        "sybil_copy_3": "same model, extra hotkey",
        "overconfident": "good model, answers only 0 or 1",
        "constant_0.2": "always says 0.2",
        "always_scam": "always says 1.0",
        "random": "uniform random",
        "flaky_40pct": "good model, answers 40% of the time",
        "lookup_cheater": "copies today's blocklists",
        "poisoner": "reports clean domains to a feed, calls them scams",
    }
    for h in miners:
        lines.append(
            f"| `{h}` | {desc.get(h, '')} | {full.skills.get(h, 0):+.3f} | "
            f"{_pct(naive.weights.get(h, 0))} | {_pct(full.weights.get(h, 0))} |"
        )
    lines += [
        "",
        f"**Honest miners' share: naive {_pct(honest_share(naive)).strip()}, "
        f"Tripwire {_pct(honest_share(full)).strip()}.**",
        "",
        "Duplicate groups found by Tripwire (they share one reward): "
        + ", ".join("{" + ", ".join(f"`{h}`" for h in g) + "}"
                    for g in full.clusters if len(g) > 1),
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
    lines += [
        "",
        "## Reading the results",
        "",
        "- **Proper scoring** makes the constant and always-scam miners worth "
        "nothing, and pays the overconfident miner less than an honest one with "
        "the same model.",
        "- **The intake filter** removes the lookup cheater's only edge: it never "
        "sees a domain that is already on a blocklist.",
        "- **Quorum + persistence** means a single short-lived listing the "
        "poisoner planted does not count, so its fake calls are scored as wrong.",
        "- **Dedupe** pays only the best (or earliest) member of a group of near-identical miners, so Sybil copies and clones of a top miner earn nothing.",
        "- **Shrinkage** keeps a tiny sample from looking like skill (it matters "
        "most for new miners and is always on in the ablations).",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=120)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="sim/report.md")
    args = ap.parse_args()

    outcomes = [run(m, args.rounds, args.seed) for m in [NAIVE, TRIPWIRE, *ABLATIONS]]
    text = report(outcomes, args.rounds, args.seed)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
