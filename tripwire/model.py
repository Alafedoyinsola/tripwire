"""Reference miner model: a hand-weighted logistic score over lexical features.

It is intentionally simple and public. Every miner starts with it, which is
exactly why it earns little on its own: miners running the unmodified
reference model give near-identical answers, get grouped as duplicates and
share one reward. To earn, a miner has to know something the reference
model does not.
"""

from __future__ import annotations

import math
from typing import Dict

from .features import extract

# Weights chosen by hand to be sensible; miners should train their own.
WEIGHTS: Dict[str, float] = {
    "bias": -3.2,
    "brand_hit": 2.4,
    "brand_typo": 1.8,
    "keywords": 0.9,
    "suspicious_tld": 1.3,
    "hyphens": 0.35,
    "mixed_digit": 0.6,
    "punycode": 1.5,
    "digit_ratio": 1.0,
    "is_official": -6.0,
}


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def predict(domain: str) -> float:
    f = extract(domain)
    z = WEIGHTS["bias"]
    for name, w in WEIGHTS.items():
        if name != "bias":
            z += w * f.get(name, 0.0)
    return _sigmoid(z)
