"""Where validators find freshly created domains to ask about.

``NewlyRegisteredSource`` (default) samples yesterday's newly registered
domains from WhoisDS's free daily list: fresh, large and reliable.

``CertTransparencySource`` reads public Certificate Transparency logs via
crt.sh: almost every phishing site gets a TLS certificate within hours of
going live, so new certificates are an early, public, unforgeable stream of
new domains. Queries rotate between risky and ordinary words so tasks mix
scams and clean domains (the validator never tells miners which is which).

``FileSource`` reads domains from a text file (one per line), e.g. a daily
newly-registered-domains list, for validators who prefer their own feed.
"""

from __future__ import annotations

import calendar
import json
import random
import time
import urllib.parse
import urllib.request
from collections import deque
from typing import Callable, Deque, List, Optional, Set

from .features import registered_domain

_RISKY = ("wallet", "verify", "login", "airdrop", "claim", "secure", "support",
          "recover", "connect", "metamask", "coinbase", "binance", "ledger",
          "phantom", "bittensor", "paypal", "apple", "microsoft")
_ORDINARY = ("studio", "cafe", "garden", "health", "design", "travel", "media",
             "dental", "coffee", "labs", "farm", "yoga", "solar", "school", "music")


class CertTransparencySource:
    def __init__(self, max_age_hours: float = 24.0, seed: Optional[int] = None,
                 log: Callable[[str], None] = print):
        self.max_age = max_age_hours * 3600
        self.rng = random.Random(seed)
        self.buffer: Deque[str] = deque()
        self.seen: Set[str] = set()
        self.log = log

    def _query(self, word: str) -> List[str]:
        q = urllib.parse.quote(f"%{word}%")
        url = f"https://crt.sh/?q={q}&output=json&exclude=expired"
        req = urllib.request.Request(url, headers={"User-Agent": "tripwire-validator/0.1"})
        with urllib.request.urlopen(req, timeout=60) as r:
            rows = json.loads(r.read())
        cutoff = time.time() - self.max_age
        out = []
        for row in rows:
            ts = row.get("entry_timestamp", "")[:19]
            try:
                t = calendar.timegm(time.strptime(ts, "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                continue
            if t < cutoff:
                continue
            for name in str(row.get("name_value", "")).split("\n"):
                rd = registered_domain(name)
                if rd:
                    out.append(rd)
        return out

    def __call__(self, n: int) -> List[str]:
        attempts = 0
        while len(self.buffer) < n and attempts < 4:
            attempts += 1
            word = self.rng.choice(_RISKY if self.rng.random() < 0.5 else _ORDINARY)
            try:
                found = self._query(word)
            except Exception as e:
                self.log(f"crt.sh query '{word}' failed: {e}")
                continue
            for d in found:
                if d not in self.seen:
                    self.seen.add(d)
                    self.buffer.append(d)
        items = list(self.buffer)
        self.rng.shuffle(items)
        take, rest = items[:n], items[n:]
        self.buffer = deque(rest)
        return take


class NewlyRegisteredSource:
    """Yesterday's newly registered domains from WhoisDS (free daily list).

    Around 100k domains a day, published as a zip. Domains are served in a
    shuffled order so tasks are a random sample of the day's registrations.
    """

    URL = "https://www.whoisds.com/whois-database/newly-registered-domains/{key}/nrd"

    def __init__(self, seed: Optional[int] = None, log: Callable[[str], None] = print):
        self.rng = random.Random(seed)
        self.day: Optional[str] = None
        self.queue: Deque[str] = deque()
        self.log = log

    def _load(self, day: str) -> List[str]:
        import base64
        import io
        import zipfile

        key = base64.b64encode(f"{day}.zip".encode()).decode()
        req = urllib.request.Request(self.URL.format(key=key),
                                     headers={"User-Agent": "tripwire-validator/0.1"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            text = z.read(z.namelist()[0]).decode("utf-8", errors="replace")
        out = [rd for rd in (registered_domain(x) for x in text.splitlines()) if rd]
        self.rng.shuffle(out)
        return out

    def __call__(self, n: int) -> List[str]:
        yesterday = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 86400))
        if self.day != yesterday:
            try:
                self.queue = deque(self._load(yesterday))
                self.day = yesterday
                self.log(f"whoisds: {len(self.queue)} domains registered on {yesterday}")
            except Exception as e:
                self.log(f"whoisds download for {yesterday} failed: {e}")
        return [self.queue.popleft() for _ in range(min(n, len(self.queue)))]


class FileSource:
    def __init__(self, path: str):
        self.path = path
        self.pos = 0

    def __call__(self, n: int) -> List[str]:
        with open(self.path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        out = []
        while self.pos < len(lines) and len(out) < n:
            rd = registered_domain(lines[self.pos])
            self.pos += 1
            if rd:
                out.append(rd)
        return out
