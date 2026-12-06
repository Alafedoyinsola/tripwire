# Tripwire: adversarial simulation report

Seed 7, 120 rounds x 40 fresh domains (30 simulated days), 4638 resolved tasks, scam base rate 15.1%.
Intake filter removed 162 already-listed domains.

Only `researcher` and `researcher_v2` do honest work. Everyone else is lazy, broken, copying or cheating.

## Share of emissions: naive mechanism vs. Tripwire

| Miner | What it does | Skill (BSS) | Naive | Tripwire |
|---|---|---:|---:|---:|
| `researcher` | honest, adds private research signal | +0.520 |   8.9% |  30.9% |
| `researcher_v2` | honest, weaker independent signal | +0.479 |   8.9% |  26.2% |
| `reference` | runs the public reference model | +0.456 |   8.9% |  23.7% |
| `sybil_copy_1` | same model, extra hotkey | +0.456 |   8.9% |   0.0% |
| `sybil_copy_2` | same model, extra hotkey | +0.456 |   8.9% |   0.0% |
| `sybil_copy_3` | same model, extra hotkey | +0.456 |   8.9% |   0.0% |
| `overconfident` | good model, answers only 0 or 1 | +0.394 |   8.9% |  17.7% |
| `constant_0.2` | always says 0.2 | -0.019 |   8.0% |   0.0% |
| `always_scam` | always says 1.0 | -5.612 |   2.4% |   0.0% |
| `random` | uniform random | -1.571 |   5.2% |   0.0% |
| `flaky_40pct` | good model, answers 40% of the time | +0.210 |   3.6% |   0.0% |
| `lookup_cheater` | copies today's blocklists | +0.456 |   9.1% |   0.0% |
| `poisoner` | reports clean domains to a feed, calls them scams | +0.113 |   9.4% |   1.5% |

**Honest miners' share: naive 17.8%, Tripwire 57.1%.**

Duplicate groups found by Tripwire (they share one reward): {`lookup_cheater`, `reference`, `sybil_copy_1`, `sybil_copy_2`, `sybil_copy_3`}, {`flaky_40pct`, `researcher`}

## Ablation: switch off one defence at a time

| Mechanism | Honest share | Biggest non-honest winner |
|---|---:|---|
| naive |  17.8% | `poisoner` 9.4% |
| tripwire |  57.1% | `reference` 23.7% |
| tripwire - intake filter |  52.6% | `lookup_cheater` 29.6% |
| tripwire - quorum/persistence |  29.9% | `poisoner` 51.5% |
| tripwire - proper scoring |  18.2% | `reference` 9.1% |
| tripwire - dedupe |  28.6% | `reference` 11.9% |

## Reading the results

- **Proper scoring** makes the constant and always-scam miners worth nothing, and pays the overconfident miner less than an honest one with the same model.
- **The intake filter** removes the lookup cheater's only edge: it never sees a domain that is already on a blocklist.
- **Quorum + persistence** means a single short-lived listing the poisoner planted does not count, so its fake calls are scored as wrong.
- **Dedupe** pays only the best (or earliest) member of a group of near-identical miners, so Sybil copies and clones of a top miner earn nothing.
- **Shrinkage** keeps a tiny sample from looking like skill (it matters most for new miners and is always on in the ablations).
