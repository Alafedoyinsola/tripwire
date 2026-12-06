"""Check the live data sources the validator uses (public, read-only).

Usage:  python tests/check_sources.py
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire.ground_truth import CANDIDATE_FEEDS as DEFAULT_FEEDS  # noqa: E402
from tripwire.model import predict  # noqa: E402
from tripwire.task_source import NewlyRegisteredSource  # noqa: E402

ok = True
for feed in DEFAULT_FEEDS:
    t0 = time.time()
    try:
        domains = feed.fetch()
        print(f"feed {feed.name:14} {len(domains):6} domains  ({time.time() - t0:.1f}s)  e.g. {sorted(domains)[:2]}")
        ok &= len(domains) > 0
    except Exception as e:
        print(f"feed {feed.name:14} FAILED: {e}")
        ok = False

src = NewlyRegisteredSource(seed=1)
t0 = time.time()
fresh = src(10)
print(f"whoisds: {len(fresh)} sample domains registered yesterday ({time.time() - t0:.1f}s)")
for d in fresh:
    print(f"  {predict(d):.2f}  {d}")
sys.exit(0 if ok and fresh else 1)
