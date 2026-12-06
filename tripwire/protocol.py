"""Wire protocol between validators and miners (JSON over signed HTTP).

Request  POST /predict
    {"version": 1, "round_id": "r-...", "tasks": [{"id": "t1", "domain": "x.com"}]}

Response 200
    {"version": 1, "round_id": "r-...", "predictions": [{"id": "t1", "p": 0.83}]}

``p`` is the miner's probability that the domain is a scam / phishing domain
that independent threat feeds will list within the horizon.
"""

from __future__ import annotations

import json
import math
from typing import Any, Dict, Iterable, List, Mapping

VERSION = 1
PATH = "/predict"
MAX_TASKS = 256
MAX_BODY_BYTES = 256 * 1024


class ProtocolError(ValueError):
    pass


def build_request(round_id: str, tasks: Iterable[Mapping[str, str]]) -> bytes:
    payload = {
        "version": VERSION,
        "round_id": round_id,
        "tasks": [{"id": t["id"], "domain": t["domain"]} for t in tasks],
    }
    return json.dumps(payload, separators=(",", ":")).encode()


def parse_request(body: bytes) -> Dict[str, Any]:
    if len(body) > MAX_BODY_BYTES:
        raise ProtocolError("request too large")
    try:
        data = json.loads(body)
    except ValueError as e:
        raise ProtocolError(f"bad json: {e}") from None
    if not isinstance(data, dict) or data.get("version") != VERSION:
        raise ProtocolError("unsupported version")
    tasks = data.get("tasks")
    if not isinstance(tasks, list) or len(tasks) > MAX_TASKS:
        raise ProtocolError("bad tasks")
    for t in tasks:
        if not (isinstance(t, dict) and isinstance(t.get("id"), str)
                and isinstance(t.get("domain"), str) and len(t["domain"]) <= 253):
            raise ProtocolError("bad task")
    return data


def build_response(round_id: str, predictions: Mapping[str, float]) -> bytes:
    payload = {
        "version": VERSION,
        "round_id": round_id,
        "predictions": [{"id": k, "p": float(v)} for k, v in predictions.items()],
    }
    return json.dumps(payload, separators=(",", ":")).encode()


def parse_response(body: bytes, round_id: str, task_ids: Iterable[str]) -> Dict[str, float]:
    """Return the valid predictions only; anything malformed is dropped.

    Dropped answers are scored as the reference forecast (zero skill), so
    sending garbage can never be better than sending nothing.
    """
    wanted = set(task_ids)
    try:
        data = json.loads(body)
    except ValueError:
        return {}
    if not isinstance(data, dict) or data.get("round_id") != round_id:
        return {}
    preds = data.get("predictions")
    if not isinstance(preds, list):
        return {}
    out: Dict[str, float] = {}
    for item in preds:
        if not isinstance(item, dict):
            continue
        tid, p = item.get("id"), item.get("p")
        if tid not in wanted or tid in out:
            continue
        if isinstance(p, bool) or not isinstance(p, (int, float)):
            continue
        if math.isnan(p) or p < 0.0 or p > 1.0:
            continue
        out[tid] = float(p)
    return out
