"""Real-data backtest: how many newly registered domains actually get listed?

Downloads WhoisDS daily lists from days whose 7-day horizon has passed, takes
one snapshot of today's feeds, and reports:
  - the real share of new domains that ended up listed (the base rate),
  - how often the independent feeds agree,
  - how the reference miner scores against those real outcomes.

A single snapshot undercounts (a domain listed then removed is missed), so the
share is a lower bound. Usage:  python -m sim.backtest_real [--days 8 9 10 ...]
"""

import argparse
import base64
import io
import json
import os
import time
import urllib.request
import zipfile
from typing import Dict, List, Set

from tripwire.features import registered_domain
from tripwire.ground_truth import DEFAULT_FEEDS
from tripwire.model import predict

URL = "https://www.whoisds.com/whois-database/newly-registered-domains/{key}/nrd"
CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cache")


def load_day(day: str) -> List[str]:
    """One day's newly registered domains (cached in sim/.cache/)."""
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, f"whoisds-{day}.txt")
    if os.path.exists(path):
        return open(path, encoding="utf-8").read().split()
    out = _download_day(day)
    with open(path, "w", encoding="utf-8") as f:
        f.write(" ".join(out))
    return out


def load_feeds() -> Dict[str, Set[str]]:
    """Today's feed snapshot (cached per UTC day, so every script labels alike)."""
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, f"feeds-{time.strftime('%Y-%m-%d', time.gmtime())}.json")
    if os.path.exists(path):
        return {k: set(v) for k, v in json.load(open(path)).items()}
    feeds = {f.name: f.fetch() for f in DEFAULT_FEEDS}
    json.dump({k: sorted(v) for k, v in feeds.items()}, open(path, "w"))
    return feeds


def _download_day(day: str) -> List[str]:
    key = base64.b64encode(f"{day}.zip".encode()).decode()
    req = urllib.request.Request(URL.format(key=key), headers={"User-Agent": "tripwire-backtest/0.1"})
    with urllib.request.urlopen(req, timeout=90) as r:
        data = r.read()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        text = z.read(z.namelist()[0]).decode("utf-8", errors="replace")
    return sorted({rd for rd in (registered_domain(x) for x in text.splitlines()) if rd})


def auc(scores: List[float], labels: List[int]) -> float:
    pairs = sorted(zip(scores, labels))
    pos = sum(labels)
    neg = len(labels) - pos
    if not pos or not neg:
        return float("nan")
    rank_sum, i = 0.0, 0
    while i < len(pairs):  # average ranks over ties
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg = (i + 1 + j) / 2
        rank_sum += avg * sum(l for _, l in pairs[i:j])
        i = j
    return (rank_sum - pos * (pos + 1) / 2) / (pos * neg)


def brier_skill(scores: List[float], labels: List[int]) -> float:
    base = sum(labels) / len(labels)
    bs = sum((p - y) ** 2 for p, y in zip(scores, labels)) / len(labels)
    ref = sum((base - y) ** 2 for y in labels) / len(labels)
    return 1 - bs / ref if ref else float("nan")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, nargs="+", default=[8, 9, 10, 11, 12, 13, 14],
                    help="how many days ago each list was registered")
    ap.add_argument("--out", default="sim/backtest_real.json")
    args = ap.parse_args()

    feeds = load_feeds()
    for name, domains in feeds.items():
        print(f"feed {name}: {len(domains)} domains")

    rows, all_scores, all_any, all_quorum = [], [], [], []
    for ago in args.days:
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() - ago * 86400))
        try:
            domains = load_day(day)
        except Exception as e:
            print(f"{day}: not available ({e})")
            continue
        hits = {d: [n for n, s in feeds.items() if d in s] for d in domains}
        any_ = [1 if hits[d] else 0 for d in domains]
        quorum = [1 if len(hits[d]) >= 2 else 0 for d in domains]
        scores = [predict(d) for d in domains]
        per_feed = {n: sum(1 for d in domains if d in s) for n, s in feeds.items()}
        row = {"day": day, "domains": len(domains), "listed_any": sum(any_), "listed_2plus": sum(quorum),
               "per_feed": per_feed}
        rows.append(row)
        all_scores += scores
        all_any += any_
        all_quorum += quorum
        print(f"{day}: {len(domains)} domains, listed by any feed {sum(any_)} "
              f"({100 * sum(any_) / len(domains):.2f}%), by 2+ feeds {sum(quorum)}  {per_feed}")

    if not rows:
        raise SystemExit("no WhoisDS lists could be downloaded")
    n = len(all_scores)
    top = sorted(range(n), key=lambda i: -all_scores[i])
    summary = {
        "days": len(rows), "domains": n,
        "base_rate_any": sum(all_any) / n, "base_rate_2plus": sum(all_quorum) / n,
        "reference_auc_any": auc(all_scores, all_any),
        "reference_bss_any": brier_skill(all_scores, all_any),
        "reference_precision_top100_any": sum(all_any[i] for i in top[:100]) / 100,
        "reference_precision_top1000_any": sum(all_any[i] for i in top[:1000]) / 1000,
        "rows": rows,
    }
    print(json.dumps({k: v for k, v in summary.items() if k != "rows"}, indent=1))
    json.dump(summary, open(args.out, "w"), indent=1)


if __name__ == "__main__":
    main()
