"""Calibrate the reference miner on real outcomes, and test it on other days.

The hand-set feature weights decide the ranking. This fits two numbers on top
(Platt scaling: p = sigmoid(a * raw_logit + b)) so the probabilities match how
often new domains really get listed, then reports on held-out days.

Usage:  python -m sim.calibrate_reference [--train D D D] [--test D D]
"""

import argparse
import json
import math
from typing import List, Tuple

from sim.backtest_real import auc, brier_skill, load_day, load_feeds
from tripwire.model import raw_logit


def sig(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def fit_platt(z: List[float], y: List[int], iters: int = 50) -> Tuple[float, float]:
    """Logistic regression of y on z (two parameters), by Newton's method."""
    a, b = 1.0, 0.0
    for _ in range(iters):
        ga = gb = haa = hab = hbb = 0.0
        for zi, yi in zip(z, y):
            p = sig(a * zi + b)
            r = p - yi
            w = p * (1 - p)
            ga += r * zi
            gb += r
            haa += w * zi * zi
            hab += w * zi
            hbb += w
        det = haa * hbb - hab * hab
        if det <= 0:
            break
        da = (hbb * ga - hab * gb) / det
        db = (haa * gb - hab * ga) / det
        a, b = a - da, b - db
        if abs(da) + abs(db) < 1e-9:
            break
    return a, b


def fit_logistic(X: List[List[float]], y: List[int], iters: int = 30) -> List[float]:
    """Logistic regression (weights for each column, then an intercept), by
    Newton's method. For the handful of features a simulated miner uses."""
    k = len(X[0]) + 1
    w = [0.0] * k
    for _ in range(iters):
        g = [0.0] * k
        H = [[0.0] * k for _ in range(k)]
        for xi, yi in zip(X, y):
            row = list(xi) + [1.0]
            p = sig(sum(a * b for a, b in zip(w, row)))
            r, v = p - yi, p * (1 - p)
            for i in range(k):
                g[i] += r * row[i]
                for j in range(i, k):
                    H[i][j] += v * row[i] * row[j]
        for i in range(k):
            H[i][i] += 1e-6
            for j in range(i):
                H[i][j] = H[j][i]
        step = _solve(H, g)
        w = [a - b for a, b in zip(w, step)]
        if sum(abs(x) for x in step) < 1e-9:
            break
    return w


def _solve(A: List[List[float]], b: List[float]) -> List[float]:
    """Gaussian elimination with partial pivoting (small systems)."""
    n = len(b)
    M = [row[:] + [b[i]] for i, row in enumerate(A)]
    for c in range(n):
        piv = max(range(c, n), key=lambda r: abs(M[r][c]))
        M[c], M[piv] = M[piv], M[c]
        for r in range(c + 1, n):
            f = M[r][c] / M[c][c]
            for j in range(c, n + 1):
                M[r][j] -= f * M[c][j]
    x = [0.0] * n
    for i in range(n - 1, -1, -1):
        x[i] = (M[i][n] - sum(M[i][j] * x[j] for j in range(i + 1, n))) / M[i][i]
    return x


def labelled(days: List[str]) -> Tuple[List[float], List[int]]:
    listed = set().union(*load_feeds().values())
    z, y = [], []
    for day in days:
        for d in load_day(day):
            z.append(raw_logit(d))
            y.append(1 if d in listed else 0)
    return z, y


def report(name: str, p: List[float], y: List[int]) -> dict:
    top = sorted(range(len(p)), key=lambda i: -p[i])
    out = {
        "domains": len(y), "scams": sum(y), "base_rate": sum(y) / len(y),
        "mean_prediction": sum(p) / len(p),
        "auc": auc(p, y), "brier_skill": brier_skill(p, y),
        "precision_top100": sum(y[i] for i in top[:100]) / 100,
        "precision_top1000": sum(y[i] for i in top[:1000]) / 1000,
        "lift_top1000": (sum(y[i] for i in top[:1000]) / 1000) / (sum(y) / len(y)),
    }
    print(name, json.dumps({k: round(v, 5) if isinstance(v, float) else v for k, v in out.items()}))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", nargs="+", default=["2026-11-23", "2026-11-24", "2026-11-25"])
    ap.add_argument("--test", nargs="+", default=["2026-11-27", "2026-11-28"])
    ap.add_argument("--out", default="sim/calibration.json")
    args = ap.parse_args()

    zt, yt = labelled(args.train)
    a, b = fit_platt(zt, yt)
    print(f"fitted on {args.train}: a={a:.4f} b={b:.4f} ({sum(yt)} scams in {len(yt)} domains)")

    zs, ys = labelled(args.test)
    raw = report("test, uncalibrated", [sig(z) for z in zs], ys)
    cal = report("test, calibrated  ", [sig(a * z + b) for z in zs], ys)
    json.dump({"train_days": args.train, "test_days": args.test, "a": a, "b": b,
               "test_uncalibrated": raw, "test_calibrated": cal}, open(args.out, "w"), indent=1)


if __name__ == "__main__":
    main()
