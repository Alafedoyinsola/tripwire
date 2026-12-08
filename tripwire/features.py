"""Lexical features of a domain name, used by the reference miner.

This is deliberately only a *starting point*. Miners compete by adding
better signals: WHOIS age and registrar, DNS and hosting, TLS certificate
details, page content, screenshots, threat-intel APIs, their own models.
"""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# The Public Suffix List (publicsuffix.org, MPL-2.0), shipped in
# tripwire/data/, so "shop.com.br", "x.edu.pk" or "y.uk.com" reduce to the
# name someone actually registered, never to a shared suffix like "com.br".
_PSL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "public_suffix_list.dat")
_PSL: Optional[Tuple[Set[str], Set[str], Set[str]]] = None


def _psl() -> Tuple[Set[str], Set[str], Set[str]]:
    global _PSL
    if _PSL is None:
        rules, wild, exc = set(), set(), set()
        with open(_PSL_PATH, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                try:
                    line = ".".join(l.encode("idna").decode("ascii") if not l.isascii() else l
                                    for l in line.lower().split("."))
                except UnicodeError:
                    continue
                if line.startswith("!"):
                    exc.add(line[1:])
                elif line.startswith("*."):
                    wild.add(line[2:])
                else:
                    rules.add(line)
        _PSL = (rules, wild, exc)
    return _PSL


def _suffix_len(labels: List[str]) -> int:
    """Number of trailing labels that form the public suffix (PSL algorithm:
    the longest matching rule wins, and an exception rule beats everything)."""
    rules, wild, exc = _psl()
    best = 1  # implicit "*" rule: an unknown TLD is a one-label suffix
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        n = len(labels) - i
        if cand in exc:
            return n - 1
        if cand in rules:
            best = max(best, n)
        if i + 1 < len(labels) and ".".join(labels[i + 1:]) in wild:
            best = max(best, n)
    return best


def registered_domain(host: str) -> Optional[str]:
    """``login.secure.example.co.uk`` -> ``example.co.uk``; None if invalid
    or if the host is itself a public suffix (``com.br``)."""
    host = host.strip().strip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.match(l) for l in labels):
        return None
    if labels[-1].isdigit():
        return None  # bare IPv4
    n = _suffix_len(labels)
    if len(labels) <= n:
        return None
    return ".".join(labels[-(n + 1):])


# Brands most impersonated in crypto / account-takeover phishing, with the
# registrable domains they really use.
BRANDS: Dict[str, set] = {
    "metamask": {"metamask.io"},
    "phantom": {"phantom.app", "phantom.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "ledger": {"ledger.com"},
    "trezor": {"trezor.io"},
    "uniswap": {"uniswap.org"},
    "opensea": {"opensea.io"},
    "kraken": {"kraken.com"},
    "okx": {"okx.com"},
    "trustwallet": {"trustwallet.com"},
    "bittensor": {"bittensor.com"},
    "opentensor": {"opentensor.ai"},
    "moongate": {"moongate.one"},
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "google": {"google.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
    "github": {"github.com"},
    "devpost": {"devpost.com"},
    "hackquest": {"hackquest.io"},
}

KEYWORDS = (
    "login", "signin", "verify", "verification", "secure", "wallet", "airdrop",
    "claim", "support", "update", "account", "recover", "restore", "connect",
    "bonus", "gift", "reward", "kyc", "unlock", "invite", "inv2", "auth",
    "validate", "sync", "dapp", "mint", "free", "careers", "hiring", "refund",
    "billing", "helpdesk", "unstake", "migrate",
)

SUSPICIOUS_TLDS = {
    "online", "xyz", "top", "site", "live", "click", "shop", "icu", "buzz",
    "cfd", "sbs", "rest", "quest", "support", "cyou", "lol", "monster", "bond",
    "vip", "work", "info", "pro", "cc", "su", "tk", "ml", "ga", "cf", "gq",
}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _edit_distance_le(a: str, b: str, limit: int) -> bool:
    """True if Levenshtein(a, b) <= limit (banded DP, cheap for short strings)."""
    if abs(len(a) - len(b)) > limit:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        row_min = cur[0]
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            row_min = min(row_min, cur[j])
        if row_min > limit:
            return False
        prev = cur
    return prev[-1] <= limit


def extract(domain: str) -> Dict[str, float]:
    """Numeric features for a registrable domain (e.g. ``inv2moongate.online``)."""
    d = domain.lower()
    parts = d.split(".")
    tld = parts[-1]
    name = ".".join(parts[:-1])
    flat = name.replace("-", "").replace(".", "")
    tokens = [t for t in re.split(r"[-.\d]+", name) if t]

    brand_hit = 0.0
    brand_typo = 0.0
    for brand, official in BRANDS.items():
        if d in official:
            continue
        if brand in flat:
            brand_hit = 1.0
        elif len(brand) >= 5 and any(
            _edit_distance_le(tok, brand, 1) for tok in tokens if len(tok) >= 4
        ):
            brand_typo = 1.0

    is_official = float(any(d in official for official in BRANDS.values()))
    kw = sum(1 for k in KEYWORDS if k in flat)
    digits = sum(c.isdigit() for c in flat)
    letters = sum(c.isalpha() for c in flat)
    vowels = sum(c in "aeiou" for c in flat)
    mixed_digit = 1.0 if re.search(r"[a-z]\d|\d[a-z]", name) else 0.0

    return {
        "length": float(len(flat)),
        "hyphens": float(name.count("-")),
        "digit_ratio": digits / max(1, len(flat)),
        "mixed_digit": mixed_digit,
        "entropy": _entropy(flat),
        "vowel_ratio": vowels / max(1, letters),
        "keywords": float(kw),
        "brand_hit": brand_hit,
        "brand_typo": brand_typo,
        "suspicious_tld": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "punycode": 1.0 if "xn--" in d else 0.0,
        "is_official": is_official,
    }
