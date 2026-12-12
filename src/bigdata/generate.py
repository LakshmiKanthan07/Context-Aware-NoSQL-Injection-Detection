"""Synthetic request-log generator (JSON lines). NOT real traffic.

Same templates as Dataset B, drawn with replacement. Families are split once,
by name, so training logs and the evaluation log never share a template.

  python -m src.bigdata.generate --records 10000 --partition train --out file.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from src.data import templates as T
from src.data.traffic import make_request

ATTACK_SHARE = 0.3
HARD_SHARE = 0.08
TEST_FRACTION = 0.25


def families(partition: str, seed: int = 7) -> dict:
    """(endpoint, kind) -> template names belonging to the partition."""
    out = {}
    for endpoint in T.BENIGN:
        for kind, source in (("benign", T.BENIGN), ("hard", T.HARD_BENIGN), ("attack", T.ATTACKS)):
            names = sorted(source[endpoint])
            random.Random(f"{seed}-{endpoint}-{kind}").shuffle(names)
            held = max(1, round(len(names) * TEST_FRACTION))
            out[(endpoint, kind)] = names[:held] if partition == "test" else names[held:]
    return out


def records(count: int, partition: str, seed: int):
    r = random.Random(seed)
    chosen = families(partition)
    endpoints = sorted(T.BENIGN)
    for i in range(count):
        endpoint = endpoints[r.randrange(len(endpoints))]
        if r.random() < ATTACK_SHARE:
            name = r.choice(chosen[(endpoint, "attack")])
            attack_type, build = T.ATTACKS[endpoint][name]
            label, hard = 1, False
        else:
            hard = r.random() < HARD_SHARE
            source = T.HARD_BENIGN if hard else T.BENIGN
            name = r.choice(chosen[(endpoint, "hard" if hard else "benign")])
            build, attack_type, label = source[endpoint][name], "none", 0
        request = make_request(endpoint, build(r), label, f"template:{name}", "synthetic", attack_type, hard,
                               form=endpoint == "login" and r.random() < 0.15)
        yield {"record_id": i, **request}


def write(count: int, partition: str, seed: int, path: Path) -> float:
    start = time.perf_counter()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for record in records(count, partition, seed):
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return time.perf_counter() - start


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--records", type=int, default=10000)
    parser.add_argument("--partition", choices=("train", "test"), default="train")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    seconds = write(args.records, args.partition, args.seed, args.out)
    print(f"{args.records} synthetic records -> {args.out} in {seconds:.2f}s")
