"""Golden byte comparisons against the original whole-document encoders."""

from __future__ import annotations

import hashlib
import json
from datetime import date
from pathlib import Path

import pytest

from contractmap import serialization
from contractmap.exporters.html import _payload
from contractmap.exporters.json_export import iter_json, to_json, write_json
from contractmap.files import write_report
from contractmap.models import AnalysisResult, Metadata, TargetInfo


def original(payload: dict, **options) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, **options)


@pytest.mark.parametrize("size", [1, 3, 256])
def test_chunks_match_original_bytes(foundry_result, monkeypatch, tmp_path, size):
    monkeypatch.setattr(serialization, "_BATCH", size)
    result = foundry_result.model_copy(deep=True)
    result.contracts.reverse()
    result.functions.reverse()
    result.target.identifier = 'å中𐀀<\n\\\t"'
    result.metadata.limits["extra"] = {"b": date(2026, 1, 1), "a": 18446744073709551618}
    result.contracts[0].chain_id = 2**128
    result.contracts[0].libraries = ["å", "c", "å"]
    result.nodes[0].attributes = {"\ue000": "z", "𐀀": "\r\b\f\0", "x": "</script>"}
    result.edges[0].confidence = 1e-7
    result.observations[0].confidence = 1e19
    expected = result.sorted_copy().model_dump(mode="json")
    pretty = original(expected, indent=2) + "\n"
    assert to_json(result) == pretty
    assert to_json(result, indent=4) == original(expected, indent=4) + "\n"
    assert to_json(result, indent=None) == original(expected, separators=(",", ":")) + "\n"
    assert write_json(result, tmp_path / "report.json").read_bytes() == pretty.encode()

    expected["observation_order"] = [o.id for o in result.observations_by_priority()]
    assert _payload(result) == original(expected).replace("<", r"\u003c")
    del expected["metadata"], expected["target"]["resolved_paths"], expected["observation_order"]
    canonical = original(expected, separators=(",", ":"))
    assert result.canonical_json() == canonical
    assert result.digest() == "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def test_empty_lists_and_header_only():
    result = AnalysisResult(
        target=TargetInfo(kind="local", identifier="test"),
        metadata=Metadata(generated_at="", tool_version="test"),
    )
    assert to_json(result) == original(result.model_dump(mode="json"), indent=2) + "\n"


def test_digest_and_export_stream_batches(foundry_result, monkeypatch):
    sizes = []
    encode = serialization._encode_batch

    def counted(records, *args):
        sizes.append(len(records))
        return encode(records, *args)

    def unexpected(*args):
        pytest.fail("digest must not materialize the canonical string")

    monkeypatch.setattr(AnalysisResult, "canonical_json", unexpected)
    monkeypatch.setattr(serialization, "_BATCH", 4)
    monkeypatch.setattr(serialization, "_encode_batch", counted)
    assert foundry_result.digest() == foundry_result.metadata.digest
    assert max(sizes) == 4
    sizes.clear()
    blocks = iter_json(foundry_result)
    assert next(blocks) == "{\n"
    assert sizes == []
    assert "".join(blocks).endswith("}\n")
    assert max(sizes) == 4


def test_failed_stream_does_not_replace_destination(tmp_path: Path):
    target = tmp_path / "report.json"
    target.write_bytes(b"old")

    def blocks():
        yield "partial"
        raise ValueError("encoding failed")

    with pytest.raises(ValueError, match="encoding failed"):
        write_report(target, blocks())
    assert target.read_bytes() == b"old"
    assert list(tmp_path.iterdir()) == [target]
