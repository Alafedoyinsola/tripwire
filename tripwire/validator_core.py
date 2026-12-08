"""The validator's loop, independent of where tasks, feeds and miners come from.

``neurons/validator.py`` wires this to the real chain and the internet;
``--mock`` wires it to the synthetic world and miners on localhost.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import protocol
from .ground_truth import Oracle
from .scoring import WeightConfig, WeightResult, compute_weights, recalibrate_benchmark


@dataclass
class MinerEndpoint:
    uid: int
    hotkey: str
    url: str                   # e.g. http://1.2.3.4:8091
    registered_block: int = 0


@dataclass
class State:
    """Everything the validator must remember across rounds and restarts."""

    intake: Dict[str, float] = field(default_factory=dict)          # domain -> intake ts
    predictions: Dict[str, Dict[str, float]] = field(default_factory=dict)  # hotkey -> {domain: p}
    asked: Dict[str, List[str]] = field(default_factory=dict)         # hotkey -> [domain]
    labels: Dict[str, int] = field(default_factory=dict)              # domain -> 0/1
    benchmark: Dict[str, float] = field(default_factory=dict)         # domain -> public model's p

    def save(self, path: str) -> None:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.__dict__, f)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: str) -> "State":
        if not os.path.exists(path):
            return cls()
        with open(path, encoding="utf-8") as f:
            return cls(**json.load(f))

    def prune(self, keep_after: float) -> None:
        """Forget tasks older than the scoring window."""
        old = {d for d, t in self.intake.items() if t < keep_after}
        if not old:
            return
        for d in old:
            self.intake.pop(d, None)
            self.labels.pop(d, None)
            self.benchmark.pop(d, None)
        for h in list(self.predictions):
            self.predictions[h] = {d: p for d, p in self.predictions[h].items() if d not in old}
        for h in list(self.asked):
            self.asked[h] = [d for d in self.asked[h] if d not in old]


def query_miner(
    miner: MinerEndpoint,
    round_id: str,
    tasks: List[Dict[str, str]],
    sign: Callable[[str, str, bytes, str], Dict[str, str]],
    timeout: float,
) -> Dict[str, float]:
    body = protocol.build_request(round_id, tasks)
    headers = {"Content-Type": "application/json"}
    headers.update(sign("POST", protocol.PATH, body, miner.hotkey))
    req = urllib.request.Request(miner.url + protocol.PATH, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(protocol.MAX_BODY_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return {}
    return protocol.parse_response(raw, round_id, [t["id"] for t in tasks])


@dataclass
class ValidatorConfig:
    tasks_per_round: int = 250   # x 288 five-minute rounds ~ the whole daily list (~70k)
    query_timeout: float = 12.0
    window_days: float = 14.0
    weight_config: WeightConfig = field(default_factory=WeightConfig)


class ValidatorCore:
    def __init__(
        self,
        *,
        oracle: Oracle,
        fresh_domains: Callable[[int], List[str]],
        refresh_feeds: Callable[[Oracle], None],
        sign: Callable[[str, str, bytes, str], Dict[str, str]],
        clock: Callable[[], float] = time.time,
        config: Optional[ValidatorConfig] = None,
        state: Optional[State] = None,
        log: Callable[[str], None] = print,
        benchmark: Optional[Callable[[str], float]] = None,
    ):
        """``benchmark``: the forecast miners must beat, recorded per task at
        intake. Live validators pass the public reference model
        (``tripwire.model.predict``); None scores against the base rate."""
        self.oracle = oracle
        self.fresh_domains = fresh_domains
        self.refresh_feeds = refresh_feeds
        self.sign = sign
        self.clock = clock
        self.cfg = config or ValidatorConfig()
        self.state = state or State()
        self.log = log
        self.benchmark = benchmark
        self.filtered_total = 0

    def run_round(self, miners: List[MinerEndpoint]) -> int:
        """Take in fresh domains, ask every miner about them, store answers."""
        now = self.clock()
        # Take exactly one round's worth: anything taken and not asked would be
        # lost from the day's list. Already-listed ones are dropped below.
        candidates = [d for d in self.fresh_domains(self.cfg.tasks_per_round)
                      if d not in self.state.intake]
        self.refresh_feeds(self.oracle)
        fresh = [d for d in candidates if not self.oracle.listed_now(d, now)]
        self.filtered_total += len(candidates) - len(fresh)
        domains = fresh[: self.cfg.tasks_per_round]
        if not domains or not miners:
            return 0

        round_id = f"r-{uuid.uuid4().hex[:12]}"
        # Task ids are random per round so a miner cannot tell a re-asked domain
        # from a new one by its id.
        ids = {f"t-{uuid.uuid4().hex[:10]}": d for d in domains}
        tasks = [{"id": i, "domain": d} for i, d in ids.items()]
        for d in domains:
            self.state.intake[d] = now
            if self.benchmark is not None:
                self.state.benchmark[d] = self.benchmark(d)

        with ThreadPoolExecutor(max_workers=min(32, len(miners))) as pool:
            futures = {
                m.hotkey: pool.submit(query_miner, m, round_id, tasks, self.sign, self.cfg.query_timeout)
                for m in miners
            }
        for hotkey, fut in futures.items():
            answers = fut.result()
            self.state.asked.setdefault(hotkey, []).extend(domains)
            preds = self.state.predictions.setdefault(hotkey, {})
            for tid, p in answers.items():
                preds[ids[tid]] = p
        return len(domains)

    def resolve(self) -> int:
        now = self.clock()
        new = 0
        for d, t in self.state.intake.items():
            if d in self.state.labels:
                continue
            y = self.oracle.resolve(d, t, now)
            if y is not None:
                self.state.labels[d] = y
                new += 1
        self.state.prune(now - self.cfg.window_days * 86400)
        self.oracle.prune(self.state.intake.keys(), now)
        return new

    def weights(self, miners: List[MinerEndpoint]) -> WeightResult:
        hotkeys = {m.hotkey for m in miners}
        asked = {h: v for h, v in self.state.asked.items() if h in hotkeys}
        preds = {h: self.state.predictions.get(h, {}) for h in asked}
        priority = {m.hotkey: m.registered_block for m in miners}
        bench = None
        if self.state.benchmark:
            # Keep the public model's calibration current before scoring against it.
            bench = recalibrate_benchmark(self.state.benchmark, self.state.labels)
        return compute_weights(preds, asked, self.state.labels, self.cfg.weight_config, priority,
                               benchmark=bench)
