"""Measure complete offline scans and individual report operations on fixed inputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import tempfile
from collections.abc import Callable
from pathlib import Path
from statistics import median
from time import perf_counter

from contractmap.config import Limits, Settings
from contractmap.exporters.html import to_html
from contractmap.exporters.json_export import to_json
from contractmap.exporters.markdown import to_markdown
from contractmap.scanner.local import scan_local


def measure(action: Callable[[], object], repeat: int) -> float:
    samples = []
    for _ in range(repeat):
        start = perf_counter()
        action()
        samples.append((perf_counter() - start) * 1000)
    return round(median(samples), 3)


def benchmark(path: Path, count: int, functions: int, repeat: int) -> None:
    abi: list[dict[str, object]] = [
        {
            "type": "function",
            "name": f"item{index}",
            "stateMutability": "view" if index % 2 else "nonpayable",
            "inputs": [],
            "outputs": [],
        }
        for index in range(functions)
    ]
    units = {f"C{i}.sol:C{i}": {"abi": abi} for i in range(count)}
    path.write_text(json.dumps({"contracts": units}), encoding="utf-8")
    settings = Settings(limits=Limits(max_nodes=count * (1 + functions)))

    result = scan_local(path, settings)
    assert result.metadata.analysis_complete
    assert len(result.contracts) == count and len(result.functions) == count * functions
    # Keep temporary directory names out of correctness checks across revisions.
    result.target.identifier = path.name
    result.metadata.generated_at = ""
    result.metadata.duration_ms = 0
    result.metadata.digest = result.digest()
    print(platform.python_version(), count, "contracts,", len(result.functions), "functions")
    print("digest", result.metadata.digest)
    for name, render in (("markdown", to_markdown), ("json", to_json), ("html", to_html)):
        text = render(result)
        print(name, hashlib.sha256(text.encode()).hexdigest())
    actions: dict[str, Callable[[], object]] = {
        "scan": lambda: scan_local(path, settings),
        "digest": result.digest,
        "json": lambda: to_json(result),
        "html": lambda: to_html(result),
        "markdown": lambda: to_markdown(result),
        "scan + markdown": lambda: to_markdown(scan_local(path, settings)),
    }
    for name, action in actions.items():
        print(f"{name:16} {measure(action, repeat):10.3f} ms", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contracts", type=int, default=1000)
    parser.add_argument("--functions", type=int, default=10)
    parser.add_argument("--repeat", type=int, default=5)
    args = parser.parse_args()
    if min(args.contracts, args.functions, args.repeat) < 1:
        parser.error("all arguments must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        benchmark(Path(tmp) / "combined.json", args.contracts, args.functions, args.repeat)
