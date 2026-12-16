"""Canonical JSON serialisation.

Output is deterministic: keys sorted, collections ordered by stable identity, and
``generated_at`` kept out of the canonical form used for digests.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from contractmap.files import write_report
from contractmap.models import AnalysisResult
from contractmap.serialization import analysis_chunks


def iter_json(result: AnalysisResult, *, indent: int | None = 2) -> Iterator[str]:
    """Yield the complete report in order, compact when indent is None."""
    if indent in (2, None):
        yield from analysis_chunks(result, "pretty" if indent == 2 else "compact")
    else:
        payload = result.sorted_copy(deep=False).model_dump(mode="json")
        yield json.dumps(payload, indent=indent, sort_keys=True, ensure_ascii=False)
    yield "\n"


def to_json(result: AnalysisResult, *, indent: int | None = 2) -> str:
    return "".join(iter_json(result, indent=indent))


def write_json(result: AnalysisResult, path: Path, *, indent: int | None = 2) -> Path:
    write_report(path, iter_json(result, indent=indent))
    return path


def load_json(path: Path) -> AnalysisResult:
    return AnalysisResult.model_validate_json(path.read_bytes())
