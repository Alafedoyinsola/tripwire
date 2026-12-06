"""Tests for the incentive mechanism, ground truth, protocol and features.

Run:  python -m unittest discover -s tests -v
"""

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tripwire import protocol  # noqa: E402
from tripwire.features import extract, registered_domain  # noqa: E402
from tripwire.ground_truth import HOUR, Oracle  # noqa: E402
from tripwire.model import predict  # noqa: E402
from tripwire.scoring import (  # noqa: E402
    WeightConfig, brier_skill, compute_weights, duplicate_clusters, expected_brier,
)


def _world(n=400, rate=0.2, seed=1):
    rng = random.Random(seed)
    labels, truth = {}, {}
    for i in range(n):
        q = rng.random() * 0.6 if rng.random() > rate else 0.4 + rng.random() * 0.6
        truth[f"t{i}"] = q
        labels[f"t{i}"] = 1 if rng.random() < q else 0
    return labels, truth


class ProperScoring(unittest.TestCase):
    def test_truthful_report_minimises_expected_brier(self):
        for q in (0.05, 0.2, 0.5, 0.8, 0.97):
            best = min((expected_brier(p / 100, q), p / 100) for p in range(101))[1]
            self.assertAlmostEqual(best, q, places=2)

    def test_lazy_strategies_get_no_skill(self):
        labels, _ = _world()
        b = sum(labels.values()) / len(labels)
        asked = list(labels)
        constant = brier_skill({t: b for t in asked}, labels, asked, b)
        always = brier_skill({t: 1.0 for t in asked}, labels, asked, b)
        silent = brier_skill({}, labels, asked, b)
        self.assertAlmostEqual(constant.skill, 0.0, places=6)
        self.assertLess(always.skill, 0)
        self.assertAlmostEqual(silent.skill, 0.0, places=6)

    def test_informed_beats_overconfident_with_same_information(self):
        labels, truth = _world(n=3000)
        b = sum(labels.values()) / len(labels)
        asked = list(labels)
        honest = brier_skill(truth, labels, asked, b)
        rounded = brier_skill({t: float(q >= 0.5) for t, q in truth.items()}, labels, asked, b)
        self.assertGreater(honest.skill, 0)
        self.assertGreater(honest.skill, rounded.skill)

    def test_shrinkage_discounts_small_samples(self):
        labels = {"a": 1, "b": 0}
        s = brier_skill({"a": 0.99, "b": 0.01}, labels, ["a", "b"], 0.5, shrinkage_k=30)
        self.assertGreater(s.skill, 0.9)
        self.assertLess(s.shrunk_skill, 0.1)


class Dedupe(unittest.TestCase):
    def test_copies_grouped_independents_not(self):
        rng = random.Random(3)
        base = {f"t{i}": rng.random() for i in range(100)}
        other = {t: min(1, max(0, p + rng.gauss(0, 0.2))) for t, p in base.items()}
        groups = duplicate_clusters({"a": base, "b": dict(base), "c": other})
        self.assertIn(["a", "b"], groups)
        self.assertIn(["c"], groups)

    def test_only_one_member_of_a_copy_group_is_paid(self):
        labels, truth = _world(n=500)
        asked = {h: list(labels) for h in ("orig", "copy1", "copy2", "indep")}
        rng = random.Random(9)
        indep = {t: min(1, max(0, q + rng.gauss(0, 0.15))) for t, q in truth.items()}
        preds = {"orig": truth, "copy1": dict(truth), "copy2": dict(truth), "indep": indep}
        res = compute_weights(preds, asked, labels, WeightConfig(),
                              priority={"orig": 1, "copy1": 5, "copy2": 6, "indep": 3})
        self.assertGreater(res.weights["orig"], 0)
        self.assertEqual(res.weights["copy1"], 0)
        self.assertEqual(res.weights["copy2"], 0)
        self.assertGreater(res.weights["indep"], 0)
        self.assertAlmostEqual(sum(res.weights.values()), 1.0)

    def test_weaker_copycat_cannot_take_the_reward(self):
        labels, truth = _world(n=500)
        flaky = {t: q for i, (t, q) in enumerate(truth.items()) if i % 3 == 0}
        asked = {"orig": list(labels), "flaky": list(labels)}
        # the copycat registered earlier, but it is worse, so it still loses
        res = compute_weights({"orig": truth, "flaky": flaky}, asked, labels,
                              WeightConfig(dup_min_overlap=20),
                              priority={"orig": 10, "flaky": 1})
        self.assertEqual(res.weights["flaky"], 0)
        self.assertAlmostEqual(res.weights["orig"], 1.0)


class GroundTruth(unittest.TestCase):
    def test_single_short_listing_does_not_count(self):
        o = Oracle(quorum=2, persist_hours=48, horizon_hours=168)
        o.record("feedA", ["poisoned.com"], 10 * HOUR)
        o.record("feedA", ["poisoned.com"], 16 * HOUR)  # removed after review
        self.assertIsNone(o.resolve("poisoned.com", 0, 100 * HOUR))
        self.assertEqual(o.resolve("poisoned.com", 0, 200 * HOUR), 0)

    def test_quorum_or_persistence_counts(self):
        o = Oracle(quorum=2, persist_hours=48, horizon_hours=168)
        o.record("feedA", ["two.com", "persist.com"], 10 * HOUR)
        o.record("feedB", ["two.com"], 20 * HOUR)
        o.record("feedA", ["persist.com"], 70 * HOUR)
        self.assertEqual(o.resolve("two.com", 0, 30 * HOUR), 1)
        self.assertEqual(o.resolve("persist.com", 0, 80 * HOUR), 1)

    def test_listed_now_powers_the_intake_filter(self):
        o = Oracle()
        o.record("feedA", ["stale.xyz"], 0)
        self.assertTrue(o.listed_now("stale.xyz", 5 * HOUR))
        self.assertFalse(o.listed_now("fresh.xyz", 5 * HOUR))


class Protocol(unittest.TestCase):
    def test_roundtrip_and_garbage_is_dropped(self):
        body = protocol.build_request("r1", [{"id": "a", "domain": "x.com"}])
        req = protocol.parse_request(body)
        self.assertEqual(req["tasks"][0]["domain"], "x.com")
        resp = (b'{"version":1,"round_id":"r1","predictions":['
                b'{"id":"a","p":0.7},{"id":"a","p":0.1},{"id":"zz","p":0.5},'
                b'{"id":"b","p":1.5},{"id":"c","p":true}]}')
        self.assertEqual(protocol.parse_response(resp, "r1", ["a", "b", "c"]), {"a": 0.7})

    def test_wrong_round_is_rejected(self):
        resp = protocol.build_response("other", {"a": 0.5})
        self.assertEqual(protocol.parse_response(resp, "r1", ["a"]), {})

    def test_oversized_request_rejected(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.parse_request(b"x" * (protocol.MAX_BODY_BYTES + 1))


class Features(unittest.TestCase):
    def test_registered_domain(self):
        self.assertEqual(registered_domain("login.secure.example.co.uk"), "example.co.uk")
        self.assertEqual(registered_domain("*.Inv2MoonGate.online."), "inv2moongate.online")
        self.assertIsNone(registered_domain("10.0.0.1"))
        self.assertIsNone(registered_domain("bad_domain!.com"))

    def test_the_email_that_started_it_looks_scammy(self):
        f = extract("inv2moongate.online")
        self.assertEqual(f["brand_hit"], 1.0)
        self.assertEqual(f["suspicious_tld"], 1.0)
        self.assertGreater(predict("inv2moongate.online"), 0.7)
        self.assertLess(predict("moongate.one"), 0.05)
        self.assertLess(predict("bluegarden.com"), 0.1)


if __name__ == "__main__":
    unittest.main()
