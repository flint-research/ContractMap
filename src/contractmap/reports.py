"""Integrity checks and filesystem operations for saved analyses."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Never, Protocol

from pydantic import ValidationError

from contractmap.errors import InputError
from contractmap.exporters.json_export import load_json
from contractmap.files import write_report as write_report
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
    for records in (result.edges, result.observations):
        if any(not 0 <= item.confidence <= 1 for item in records):
            raise InputError("confidence must be between 0 and 1")
    if not result.metadata.digest:
        raise InputError("analysis has no digest")
    if result.metadata.digest != result.digest():
        raise InputError("analysis digest mismatch")


def _check_keys(pairs: list[tuple[str, object]]) -> None:
    # Discard each object after checking its keys. No second tree is retained.
    if len({key for key, _ in pairs}) != len(pairs):
        raise InputError("duplicate JSON object key")


def _invalid_constant(_: str) -> Never:
    raise InputError("non-finite JSON number")


def _strict_load(path: Path) -> AnalysisResult:
    data = path.read_bytes()
    # Pydantic accepts repeated JSON keys with last-value-wins semantics.
    # Check the same bytes before parsing, including escaped and nested keys.
    try:
        json.loads(data, object_pairs_hook=_check_keys, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise InputError("invalid analysis JSON") from None
    return AnalysisResult.model_validate_json(data, strict=True, context={"strict_report": True})


def read_report(path: Path, *, strict: bool = False) -> AnalysisResult:
    if not path.is_file():
        raise InputError(f"{path} does not exist or is not a regular file")
    try:
        if strict:
            result = _strict_load(path)
            # Missing fields on disk must not silently acquire current defaults.
            missing = AnalysisResult.model_fields.keys() - result.model_fields_set
            missing |= {"schema_version", "analysis_complete"} - result.metadata.model_fields_set
            if missing:
                raise InputError(f"missing report fields: {', '.join(sorted(missing))}")
            verify(result)
        else:
            result = load_json(path)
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
    directories: set[Path] = set()
    destinations: set[Path] = set()
    for path in outputs:
        resolved = path.resolve()
        if resolved in seen:
            raise InputError(f"output would overwrite an input or another output: {path}")
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise InputError(f"output must be a regular file: {path}")
        if resolved in directories or any(parent in destinations for parent in resolved.parents):
            raise InputError(f"output also needed as a directory: {path}")
        if any(parent.exists() and not parent.is_dir() for parent in resolved.parents):
            raise InputError(f"output parent must be a directory: {path}")
        directories.update(resolved.parents)
        destinations.add(resolved)
        seen.add(resolved)
