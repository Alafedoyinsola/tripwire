# Tripwire: adversarial simulation at real-world rates

Seed 7. 30 days x 20,000 new domains a day (599,848 resolved tasks). **613 resolved as scams (0.102%)**, matching the ~0.1% measured on real WhoisDS lists (`sim/backtest_real.py`). Two feeds that never list the same new domain. The intake filter removed 152 already-listed domains.

Honest miners' private research signal: strength 3.0 (separation, in standard deviations, between scams and clean domains). Every model-based miner first fitted its weights and calibration on a separate training world. Skill is measured against the calibrated public reference model, so running it earns nothing. Only `researcher` and `researcher_v2` do honest work; everyone else is lazy, broken, copying or cheating.

## Share of rewards: naive mechanism vs. Tripwire

| Miner | What it does | Skill (BSS) | Naive | Tripwire |
|---|---|---:|---:|---:|
| `researcher` | honest, adds private research signal | +0.046 |   9.2% |  88.8% |
| `researcher_v2` | honest, weaker independent signal | +0.016 |   9.2% |  11.2% |
| `reference` | runs the public reference model | +0.000 |   9.2% |   0.0% |
| `sybil_copy_1` | same model, extra hotkey | +0.000 |   9.2% |   0.0% |
| `sybil_copy_2` | same model, extra hotkey | +0.000 |   9.2% |   0.0% |
| `sybil_copy_3` | same model, extra hotkey | +0.000 |   9.2% |   0.0% |
| `overconfident` | good model, answers only 0 or 1 | -0.152 |   9.2% |   0.0% |
| `constant_base_rate` | always says the base rate | -0.151 |   9.2% |   0.0% |
| `always_scam` | always says 1.0 | -1124.936 |   0.0% |   0.0% |
| `random` | uniform random | -374.712 |   4.6% |   0.0% |
| `flaky_40pct` | good model, answers 40% of the time | +0.019 |   3.7% |   0.0% |
| `lookup_cheater` | copies today's blocklists | +0.000 |   9.2% |   0.0% |
| `poisoner` | reports clean domains to a feed, calls them scams | -2.284 |   9.2% |   0.0% |

**Honest miners' share: naive 18.3%, Tripwire 100.0%.** How it builds up as scams resolve (7 days after asking): day 14: 100.0%, day 21: 100.0%, day 30 + maturation: 100.0%.

Duplicate groups found by Tripwire (one reward each): {`lookup_cheater`, `poisoner`, `reference`, `sybil_copy_1`, `sybil_copy_2`, `sybil_copy_3`}, {`flaky_40pct`, `researcher`}

## Ablation: switch off one defence at a time

| Mechanism | Honest share | Biggest non-honest winner |
|---|---:|---|
| naive |  18.3% | `poisoner` 9.2% |
| tripwire | 100.0% | `reference` 0.0% |
| tripwire - benchmark (skill vs. base rate) |  74.6% | `reference` 25.4% |
| tripwire - intake filter |  14.2% | `lookup_cheater` 85.8% |
| tripwire - quorum/persistence |   0.0% | `poisoner` 100.0% |
| tripwire - proper scoring |  18.4% | `reference` 9.2% |
| tripwire - dedupe |  87.6% | `flaky_40pct` 12.4% |
