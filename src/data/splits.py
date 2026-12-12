"""Group-based splits. A family never appears in two partitions.

The group is the origin of a request (its template, or the corpus family it was
instantiated from). Different families can still share a body shape, so the
experiments report that overlap and score unseen shapes separately.
"""
from __future__ import annotations

import random
from collections import Counter

PARTITIONS = ("train", "validation", "test")


def group_split(groups: list, strata: list, fractions: dict, seed: int) -> list:
    """Assign whole groups to partitions, balancing each stratum separately."""
    members: dict = {}
    for i, group in enumerate(groups):
        members.setdefault(group, []).append(i)
    by_stratum: dict = {}
    for group, items in members.items():
        stratum = Counter(strata[i] for i in items).most_common(1)[0][0]
        by_stratum.setdefault(stratum, []).append(group)
    rng = random.Random(seed)
    assignment: dict = {}
    for stratum in sorted(by_stratum, key=str):
        names = sorted(by_stratum[stratum])
        rng.shuffle(names)
        total = sum(len(members[g]) for g in names)
        filled = {p: 0 for p in PARTITIONS}
        for group in names:
            # Put the group where the shortfall against the target is largest.
            target = max(PARTITIONS, key=lambda p: fractions[p] - filled[p] / total)
            assignment[group] = target
            filled[target] += len(members[group])
    return [assignment[g] for g in groups]
