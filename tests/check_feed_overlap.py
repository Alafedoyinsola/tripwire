"""How independent are the threat feeds? Prints pairwise containment.

"A in B" = share of A's domains that also appear in B. A feed that is mostly
contained in another adds little independent confirmation to the quorum.

Usage:  python tests/check_feed_overlap.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire.ground_truth import CANDIDATE_FEEDS  # noqa: E402

sets = {}
for f in CANDIDATE_FEEDS:
    try:
        sets[f.name] = f.fetch()
    except Exception as e:
        print(f"{f.name}: failed ({e})")

names = list(sets)
print(f"{'A in B':>22}  " + "  ".join(f"{n[:14]:>14}" for n in names))
for a in names:
    row = []
    for b in names:
        row.append("     -        " if a == b else
                   f"{len(sets[a] & sets[b]) / max(1, len(sets[a])):>13.0%} ")
    print(f"{a:>22}  " + " ".join(row))
