"""Print resolved graph checksums for differential testing across Git revisions.

Use the same interpreter and this script with each checkout on PYTHONPATH.
Compare the two outputs to find a differing seed. See docs/AUDIT.md.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from random import Random

from contractmap.scanner.local import resolve_surface
from contractmap.sources.facts import CallFact, CallKind, ContractFacts, FunctionFact

CALL_KINDS: tuple[CallKind, ...] = ("internal", "internal", "call")


def example(seed: int) -> list[ContractFacts]:
    rng = Random(seed)
    names = [f"C{i}" for i in range(rng.randint(1, 8))]
    records = []
    for i, owner in enumerate(names):
        contract = ContractFacts(
            name=owner,
            kind=rng.choice(["interface", "contract", "contract", "contract"]),
            source_name=owner + ".sol",
        )
        contract.bases = rng.sample(names[:i], rng.randint(0, min(i, 3)))
        # Occasionally include an unknown base, repeated base or cycle.
        if rng.random() < 0.1:
            contract.bases.append(rng.choice([*names, "Missing"]))
        for index in range(rng.randrange(9)):
            name = f"item{rng.randrange(6)}"
            calls = [
                CallFact(
                    callee=f"item{rng.randrange(7)}",
                    kind=rng.choice(CALL_KINDS),
                    receiver=rng.choice([None, None, "super"]),
                )
                for _ in range(rng.randrange(4))
            ]
            contract.functions.append(
                FunctionFact(
                    name=name,
                    signature=f"{name}({index % 2})",
                    visibility=rng.choice(["external", "internal", "public"]),
                    mutability="nonpayable",
                    calls=calls,
                    implemented=rng.random() > 0.2,
                    writes=rng.choices(["a", "b", "c"], k=rng.randrange(3)),
                )
            )
        records.append(contract)
    return records


if __name__ == "__main__":
    for seed in range(1500):
        graph = example(seed)
        resolve_surface(graph)
        payload = json.dumps([asdict(c) for c in graph], sort_keys=True, separators=(",", ":"))
        print(seed, hashlib.sha256(payload.encode()).hexdigest())
