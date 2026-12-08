"""A synthetic world of newly seen domains and slow, noisy threat feeds.

Used by the adversarial simulation and by the validator's ``--mock`` mode, so
the whole subnet can be exercised locally with no chain, no wallet and no
internet. Time is virtual: one call to ``advance`` moves the clock forward.

What it models (all knobs on ``WorldConfig``):

* A stream of fresh domains: by default ~20% scams (the quick demo world);
  ``WorldConfig.realistic()`` matches measured reality, ~0.1% listed. Most scams look scammy (brand +
  keyword + cheap TLD, like ``inv2moongate.online``); some are *stealthy* and
  look like ordinary small-business names.
* Every domain has a hidden ``infra_risk`` signal (think WHOIS age, hosting,
  certificate quirks). It is informative but noisy, and only miners who do
  real work get to see it.
* Feeds list most scams hours to days later; some scams are never listed;
  a few clean domains are listed by mistake and removed on review. Some
  scams are already listed by the time the validator first sees them.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .ground_truth import HOUR, Oracle

FEEDS = ("openphish", "cert_pl", "phishing_database")

_BENIGN_WORDS = (
    "blue", "river", "cafe", "studio", "labs", "media", "health", "garden",
    "tech", "data", "cloud", "travel", "home", "design", "law", "dental",
    "pizza", "yoga", "bike", "coffee", "book", "art", "fit", "solar", "pet",
    "farm", "build", "learn", "code", "north", "maple", "pixel", "urban",
    "green", "bright", "craft", "local", "smart", "nova", "peak", "harbor",
)
_BENIGN_TLDS = ("com",) * 10 + ("net", "org", "io", "co", "app", "dev", "shop", "online", "xyz", "site")
_BRANDS = ("metamask", "phantom", "coinbase", "binance", "ledger", "trezor", "uniswap",
           "opensea", "kraken", "okx", "trustwallet", "bittensor", "moongate", "paypal")
_TYPOS = ("metamsk", "rnetamask", "coinbse", "binnance", "phantorn", "ledgre",
          "trezzor", "unlswap", "openseaa", "krakken", "bittensr", "paypa1")
_SCAM_KW = ("login", "verify", "secure", "wallet", "airdrop", "claim", "support",
            "recover", "connect", "bonus", "reward", "kyc", "unlock", "inv2", "sync",
            "careers", "unstake", "migrate")
_SCAM_TLDS = ("online", "xyz", "top", "site", "live", "click", "shop", "icu",
              "buzz", "cfd", "sbs", "com", "com", "net", "app", "io")


@dataclass
class WorldConfig:
    scam_rate: float = 0.20
    stealth_fraction: float = 0.30      # scams that look like benign names
    catch_rate: float = 0.85            # scams that feeds eventually list
    false_listing_rate: float = 0.01    # clean domains listed by mistake
    prelisted_fraction: float = 0.20    # scams already listed at first sight
    min_delay_h: float = 2.0
    max_delay_h: float = 120.0
    removed_after_h: float = 6.0        # mistaken listings are removed on review
    signal_strength: float = 1.6        # separation of infra_risk between classes
    feeds: Sequence[str] = FEEDS        # feeds that exist in this world
    feeds_per_scam: Sequence[int] = (1, 2, 2, 3)  # how many feeds list a caught scam

    @classmethod
    def realistic(cls) -> "WorldConfig":
        """Matches what sim/backtest_real.py measured on real new domains:
        ~0.1% get listed within a week, two feeds that matter (OpenPhish's
        free feed lists almost none), and no new domain on both of them."""
        return cls(scam_rate=0.003, catch_rate=0.35, false_listing_rate=0.0001,
                   prelisted_fraction=0.10, feeds=("cert_pl", "phishing_database"),
                   feeds_per_scam=(1,))


@dataclass
class Domain:
    name: str
    is_scam: bool
    stealth: bool
    infra_risk: float
    # feed -> (listed_at, removed_at or None)
    listings: Dict[str, Tuple[float, Optional[float]]] = field(default_factory=dict)


class World:
    def __init__(self, seed: int = 7, config: Optional[WorldConfig] = None, start: float = 0.0):
        self.rng = random.Random(seed)
        self.cfg = config or WorldConfig()
        self.now = start
        self.domains: Dict[str, Domain] = {}
        self.listed: Dict[str, Domain] = {}  # only domains that ever get a listing

    # -- generating domains -------------------------------------------------

    def _benign_name(self) -> str:
        r = self.rng
        # 2 or 3 words, so there are enough distinct names for a large world
        words = r.sample(_BENIGN_WORDS, r.choice((2, 3)))
        sep = r.choice(("", "", "-"))
        name = sep.join(words)
        if r.random() < 0.15:
            name += str(r.randint(1, 99))
        return f"{name}.{r.choice(_BENIGN_TLDS)}"

    def _scam_name(self) -> str:
        r = self.rng
        brand = r.choice(_TYPOS) if r.random() < 0.3 else r.choice(_BRANDS)
        kw = r.choice(_SCAM_KW)
        pattern = r.randrange(5)
        if pattern == 0:
            name = f"{brand}-{kw}"
        elif pattern == 1:
            name = f"{kw}{brand}"
        elif pattern == 2:
            name = f"{brand}{kw}{r.randint(1, 9)}"
        elif pattern == 3:
            name = f"{kw}-{brand}-{r.choice(_SCAM_KW)}"
        else:
            name = f"{brand}{r.choice(('app', 'io', 'hub', 'portal', 'dex'))}"
        return f"{name}.{r.choice(_SCAM_TLDS)}"

    def _new_domain(self) -> Domain:
        r, c = self.rng, self.cfg
        is_scam = r.random() < c.scam_rate
        stealth = is_scam and r.random() < c.stealth_fraction
        while True:
            name = self._benign_name() if (not is_scam or stealth) else self._scam_name()
            if name not in self.domains:
                break
        mu = c.signal_strength / 2 if is_scam else -c.signal_strength / 2
        d = Domain(name, is_scam, stealth, r.gauss(mu, 1.0))

        prelisted = is_scam and r.random() < c.prelisted_fraction
        if is_scam and (prelisted or r.random() < c.catch_rate):
            n_feeds = r.choice(tuple(c.feeds_per_scam))
            base = self.now - r.uniform(1, 24) * HOUR if prelisted else \
                self.now + r.uniform(c.min_delay_h, c.max_delay_h) * HOUR
            for feed in r.sample(list(c.feeds), n_feeds):
                d.listings[feed] = (base + r.uniform(0, 12) * HOUR, None)
        elif not is_scam and r.random() < c.false_listing_rate:
            t = self.now + r.uniform(c.min_delay_h, c.max_delay_h) * HOUR
            d.listings[r.choice(tuple(c.feeds))] = (t, t + c.removed_after_h * HOUR)
        self.domains[name] = d
        if d.listings:
            self.listed[name] = d
        return d

    def fresh_domains(self, n: int) -> List[str]:
        return [self._new_domain().name for _ in range(n)]

    # -- feeds ----------------------------------------------------------------

    def poison(self, domain: str, feed: str, duration_h: float = 6.0) -> None:
        """An attacker gets ``domain`` onto one feed until review removes it."""
        d = self.domains[domain]
        d.listings.setdefault(feed, (self.now + HOUR, self.now + (1 + duration_h) * HOUR))
        self.listed[domain] = d

    def feed_snapshot(self, feed: str) -> List[str]:
        out = []
        for d in self.listed.values():
            lst = d.listings.get(feed)
            if lst and lst[0] <= self.now and (lst[1] is None or self.now < lst[1]):
                out.append(d.name)
        return out

    def refresh_oracle(self, oracle: Oracle) -> None:
        for feed in self.cfg.feeds:
            oracle.record(feed, self.feed_snapshot(feed), self.now)

    def listed_anywhere_now(self, domain: str) -> bool:
        d = self.domains[domain]
        return any(s <= self.now and (e is None or self.now < e) for s, e in d.listings.values())

    def advance(self, hours: float) -> None:
        self.now += hours * HOUR
