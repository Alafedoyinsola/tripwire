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
    recalibrate_benchmark,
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

    def test_registered_domain_public_suffix_list(self):
        # Shared suffixes are never treated as a domain someone registered.
        for suffix in ("com.br", "edu.pk", "uk.com", "desa.id", "co.tz"):
            self.assertIsNone(registered_domain(suffix))
        self.assertEqual(registered_domain("shop.contabil.com.br"), "contabil.com.br")
        self.assertEqual(registered_domain("x.uk.com"), "x.uk.com")
        self.assertEqual(registered_domain("phish.github.io"), "phish.github.io")
        self.assertEqual(registered_domain("x.y.ck"), "x.y.ck")      # wildcard rule *.ck
        self.assertEqual(registered_domain("foo.www.ck"), "www.ck")  # exception rule !www.ck

    def test_rare_scams_do_not_merge_independent_miners(self):
        # At a ~0.1% scam rate every honest answer is tiny; two independent
        # models must still not look like copies, while a real copy must.
        import random
        rng = random.Random(3)
        tasks = [f"t{i}" for i in range(3000)]
        a = {t: rng.uniform(0.0002, 0.004) for t in tasks}
        b = {t: rng.uniform(0.0002, 0.004) for t in tasks}
        copy = dict(a)
        groups = duplicate_clusters({"a": a, "b": b, "copy": copy})
        self.assertIn(["a", "copy"], groups)
        self.assertIn(["b"], groups)

    def test_benchmark_pays_only_for_improvement(self):
        # Skill is measured against the public model's forecast: copying it,
        # or staying silent, is worth exactly zero; adding signal is worth more.
        import random
        rng = random.Random(11)
        tasks = [f"t{i}" for i in range(20000)]
        truth = {t: (0.3 if rng.random() < 0.01 else 0.0005) for t in tasks}
        labels = {t: int(rng.random() < q) for t, q in truth.items()}
        public = {t: (0.02 if q > 0.01 else 0.0008) for t, q in truth.items()}  # blurry
        copy = brier_skill(public, labels, tasks, 0.003, benchmark=public)
        silent = brier_skill({}, labels, tasks, 0.003, benchmark=public)
        better = brier_skill(truth, labels, tasks, 0.003, benchmark=public)
        self.assertAlmostEqual(copy.skill, 0.0, places=12)
        self.assertAlmostEqual(silent.skill, 0.0, places=12)
        self.assertGreater(better.skill, 0.0)

    def test_stale_benchmark_is_recalibrated(self):
        # If the public model's probabilities drift (here: 100x too low), a
        # miner answering the plain base rate would "beat" it without knowing
        # anything. Recalibrating on resolved history removes that free win.
        rng = random.Random(5)
        tasks = [f"t{i}" for i in range(6000)]
        truth = {t: (0.4 if rng.random() < 0.15 else 0.05) for t in tasks}
        labels = {t: int(rng.random() < q) for t, q in truth.items()}
        stale = {t: q / 100 for t, q in truth.items()}
        fixed = recalibrate_benchmark(stale, labels)
        base = sum(labels.values()) / len(labels)
        self.assertAlmostEqual(sum(fixed.values()) / len(fixed), base, places=2)
        lazy = {t: base for t in tasks}
        self.assertGreater(brier_skill(lazy, labels, tasks, base, benchmark=stale).skill, 0.05)
        self.assertLessEqual(brier_skill(lazy, labels, tasks, base, benchmark=fixed).skill, 0.0)

    def test_shrinkage_counts_scams_not_tasks(self):
        # 5,000 tasks but only 2 scams is still thin evidence.
        labels = {f"t{i}": 0 for i in range(5000)}
        labels["t0"] = labels["t1"] = 1
        preds = {t: (0.9 if y else 0.0002) for t, y in labels.items()}
        s = brier_skill(preds, labels, list(labels), base_rate=2 / 5000)
        self.assertEqual(s.n_positive, 2)
        self.assertLess(s.shrunk_skill, 0.2 * s.skill + 1e-9)

    def test_the_email_that_started_it_looks_scammy(self):
        f = extract("inv2moongate.online")
        self.assertEqual(f["brand_hit"], 1.0)
        self.assertEqual(f["suspicious_tld"], 1.0)
        # Calibrated to real outcomes (~0.1% of new domains get listed), so the
        # signal is relative: far above the base rate and a normal name.
        scam, normal = predict("inv2moongate.online"), predict("bluegarden.com")
        self.assertGreater(scam, 10 * 0.0012)
        self.assertGreater(scam, 20 * normal)
        self.assertLess(predict("moongate.one"), 0.001)  # the real company


if __name__ == "__main__":
    unittest.main()
