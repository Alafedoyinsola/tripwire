"""Delayed ground truth: did a domain end up on independent threat feeds?

A task is a domain the validator saw *before any feed listed it*. After a
horizon (default 7 days) it resolves to:

* 1 (scam) if it was listed by at least ``quorum`` independent feeds, or by
  one feed for at least ``persist_hours`` (a listing that survives review);
* 0 (not scam) otherwise.

Two attacks this closes:

* **Lookup cheating.** A miner that just checks today's blocklists learns
  nothing, because domains already listed at intake are never asked.
* **Ground-truth poisoning.** A miner that predicts 1 for a clean domain and
  then reports it to a feed gains nothing, because a single short-lived
  listing (removed on review) does not count.
"""

from __future__ import annotations

import re
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set

from .features import registered_domain

HOUR = 3600.0


@dataclass
class Sighting:
    first_seen: float
    last_seen: float


@dataclass
class Oracle:
    """Tracks feed sightings over time and turns them into labels."""

    quorum: int = 2
    persist_hours: float = 48.0
    horizon_hours: float = 168.0
    # domain -> feed name -> sighting
    sightings: Dict[str, Dict[str, Sighting]] = field(default_factory=dict)

    def record(self, feed: str, domains: Iterable[str], now: float) -> None:
        for d in domains:
            per_feed = self.sightings.setdefault(d, {})
            s = per_feed.get(feed)
            if s is None:
                per_feed[feed] = Sighting(now, now)
            else:
                s.last_seen = now

    def prune(self, keep: Iterable[str], now: float, recent_hours: float = 48.0) -> None:
        """Drop sightings nobody needs: not a task, and not seen recently."""
        keep = set(keep)
        cutoff = now - recent_hours * HOUR
        for d in list(self.sightings):
            if d in keep:
                continue
            if all(s.last_seen < cutoff for s in self.sightings[d].values()):
                del self.sightings[d]

    def listed_now(self, domain: str, now: float, freshness_hours: float = 24.0) -> bool:
        """Is the domain on any feed right now (seen in the last refresh window)?"""
        for s in self.sightings.get(domain, {}).values():
            if now - s.last_seen <= freshness_hours * HOUR:
                return True
        return False

    def ever_listed_before(self, domain: str, t: float) -> bool:
        return any(s.first_seen <= t for s in self.sightings.get(domain, {}).values())

    def resolve(self, domain: str, intake_ts: float, now: float) -> Optional[int]:
        """Label for a task taken in at ``intake_ts``; None until it matures."""
        window_end = intake_ts + self.horizon_hours * HOUR
        per_feed = self.sightings.get(domain, {})
        # Listings seen before intake count too; in normal operation such
        # domains are never asked (see ``listed_now``), so this only matters
        # when the intake filter is switched off for ablation tests.
        in_window = {
            name: s for name, s in per_feed.items() if s.first_seen <= window_end
        }
        if len(in_window) >= self.quorum:
            return 1
        for s in in_window.values():
            if (s.last_seen - s.first_seen) >= self.persist_hours * HOUR:
                return 1
        if now < window_end:
            return None  # could still be listed, or a listing could still persist
        return 0


# ---------------------------------------------------------------------------
# Live public feeds (used by the real validator)
# ---------------------------------------------------------------------------

_URL_HOST = re.compile(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", re.I)


def _domains_from_url_lines(text: str) -> Set[str]:
    out: Set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _URL_HOST.match(line)
        host = m.group(1) if m else line.split("/")[0]
        rd = registered_domain(host)
        if rd:
            out.add(rd)
    return out


def _fetch(url: str, timeout: float = 30.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "tripwire-validator/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


@dataclass
class UrlListFeed:
    """A public feed published as one URL per line."""

    name: str
    url: str

    def fetch(self) -> Set[str]:
        return _domains_from_url_lines(_fetch(self.url))


# Free, no-key feeds run by different organisations (checked 2026-12-06).
# URLhaus was dropped: since Oct 2026 its exports need an Auth-Key.
CANDIDATE_FEEDS: List[UrlListFeed] = [
    UrlListFeed("openphish", "https://openphish.com/feed.txt"),
    UrlListFeed("cert_pl", "https://hole.cert.pl/domains/v2/domains.txt"),
    UrlListFeed(
        "phishing_army",
        "https://phishing.army/download/phishing_army_blocklist.txt",
    ),
    UrlListFeed(
        "phishing_database",
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/"
        "master/phishing-domains-ACTIVE.txt",
    ),
]


def refresh_feeds(
    oracle: Oracle,
    feeds: Iterable[UrlListFeed],
    now: Optional[float] = None,
    log: Callable[[str], None] = print,
) -> None:
    now = time.time() if now is None else now
    for feed in feeds:
        try:
            domains = feed.fetch()
        except Exception as e:  # a feed being down must never stop the validator
            log(f"feed {feed.name} failed: {e}")
            continue
        oracle.record(feed.name, domains, now)
        log(f"feed {feed.name}: {len(domains)} domains")

# The quorum is only as strong as the feeds are independent. Measured on
# 2026-12-06 (tests/check_feed_overlap.py): Phishing Army contains 100% of
# CERT Polska and 91% of OpenPhish, so it is an aggregate of the others and
# would let one listing count twice. The remaining three overlap 0-27%.
DEFAULT_FEEDS: List[UrlListFeed] = [f for f in CANDIDATE_FEEDS if f.name != "phishing_army"]
