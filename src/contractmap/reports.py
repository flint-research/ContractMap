"""Integrity checks and filesystem operations for saved analyses."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Protocol

from pydantic import ValidationError

from contractmap.errors import InputError
from contractmap.exporters.json_export import load_json
from contractmap.models import SCHEMA_VERSION, AnalysisResult


class _Identified(Protocol):
    id: str


def _ids(kind: str, items: Iterable[_Identified]) -> set[str]:
    seen: set[str] = set()
    for item in items:
        if not item.id or item.id in seen:
            raise InputError(f"empty or duplicate {kind} id: {item.id!r}")
        seen.add(item.id)
    return seen


def check_references(result: AnalysisResult) -> None:
    contracts = _ids("contract", result.contracts)
    nodes = _ids("node", result.nodes)
    _ids("function", result.functions)
    _ids("role", result.roles)
    _ids("edge", result.edges)
    _ids("observation", result.observations)
    for group in (result.functions, result.nodes, result.roles):
        for item in group:
            if item.contract_id is not None and item.contract_id not in contracts:
                raise InputError(f"unknown contract for {item.id!r}")
    for observation in result.observations:
        if observation.subject not in contracts:
            raise InputError(f"unknown contract for observation {observation.id!r}")
    for edge in result.edges:
        if edge.source not in nodes or edge.target not in nodes:
            raise InputError(f"unknown endpoint for edge {edge.id!r}")


def verify(result: AnalysisResult) -> None:
    """Check current schema, references and semantic checksum. No network or compiler."""

    if result.schema_version != SCHEMA_VERSION or result.metadata.schema_version != SCHEMA_VERSION:
        raise InputError(f"expected analysis and metadata schema {SCHEMA_VERSION}")
    for field in ("chain_id", "block_number"):
        target = getattr(result.target, field)
        chain = getattr(result.chain, field)
        if target is not None and chain is not None and target != chain:
            raise InputError(f"conflicting {field} in target and chain")
    check_references(result)
    if not result.metadata.digest:
        raise InputError("analysis has no digest")
    if result.metadata.digest != result.digest():
        raise InputError("analysis digest mismatch")


def read_report(path: Path, *, strict: bool = False) -> AnalysisResult:
    if not path.is_file():
        raise InputError(f"{path} does not exist or is not a regular file")
    try:
        result = load_json(path)
        if strict:
            # Missing fields on disk must not silently acquire current defaults.
            missing = AnalysisResult.model_fields.keys() - result.model_fields_set
            missing |= {"schema_version", "analysis_complete"} - result.metadata.model_fields_set
            if missing:
                raise InputError(f"missing report fields: {', '.join(sorted(missing))}")
            verify(result)
        else:
            check_references(result)
        return result
    except ValidationError as exc:
        # Never reproduce raw input (potentially containing credentials) in diagnostics.
        first = exc.errors(include_input=False, include_url=False)[0]
        field = ".".join(str(key) for key in first["loc"]) or "root"
        raise InputError(f"{path}: invalid analysis at {field} ({first['type']})") from None
    except (OSError, InputError) as exc:
        raise InputError(f"{path}: {exc}") from None


def check_outputs(inputs: list[Path], outputs: list[Path]) -> None:
    seen = {path.resolve() for path in inputs}
    for path in outputs:
        resolved = path.resolve()
        if resolved in seen:
            raise InputError(f"output would overwrite an input or another output: {path}")
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise InputError(f"output must be a regular file: {path}")
        seen.add(resolved)


def write_report(path: Path, text: str) -> None:
    """Publish a complete file in one rename, leaving prior results intact on failure."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(text.encode("utf-8"))
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
