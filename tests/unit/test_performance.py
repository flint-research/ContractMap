"""Structural performance checks that do not depend on runner speed."""

from __future__ import annotations

import json

import pytest

from contractmap.exporters.html import to_html
from contractmap.exporters.json_export import to_json
from contractmap.exporters.markdown import to_markdown
from contractmap.models import AnalysisResult, ProxyInfo


def test_output_ordering_does_not_modify_nested_input(foundry_result: AnalysisResult) -> None:
    result = foundry_result.model_copy(deep=True)
    result.contracts.reverse()
    contract = result.contracts[0]
    contract.base_contracts = ["B", "A", "B"]
    contract.proxy = ProxyInfo(facets={"b": "second", "a": "first"})
    original = result.model_dump_json()
    to_html(result)
    payload = json.loads(to_json(result))
    actual = next(c for c in payload["contracts"] if c["id"] == contract.id)
    assert actual["base_contracts"] == ["A", "B"]
    assert result.digest() == result.sorted_copy().digest()
    assert result.model_dump_json() == original
    independent = result.sorted_copy()
    independent.functions[0].access.roles.append("new")
    assert result.model_dump_json() == original


def test_markdown_visits_entry_points_a_constant_number_of_times(
    foundry_result: AnalysisResult, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = AnalysisResult.entry_points
    calls = 0

    def counted(self: AnalysisResult):
        nonlocal calls
        calls += 1
        return original(self)

    monkeypatch.setattr(AnalysisResult, "entry_points", counted)
    text = to_markdown(foundry_result)
    for contract in foundry_result.contracts:
        count = sum(f.contract_id == contract.id for f in original(foundry_result))
        assert f"| {contract.name} | {contract.kind} | - | - | {count} |" in text
    assert calls <= 2


def test_digest_matches_original_canonical_format(foundry_result: AnalysisResult) -> None:
    payload = json.loads(foundry_result.sorted_copy().model_dump_json())
    del payload["metadata"], payload["target"]["resolved_paths"]
    expected = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert foundry_result.canonical_json() == expected
    assert foundry_result.digest() == foundry_result.metadata.digest


def test_local_signature_work_is_bounded_to_one_scan(tmp_path, monkeypatch: pytest.MonkeyPatch):
    from contractmap.config import Settings
    from contractmap.evm.hashing import keccak_hex
    from contractmap.graph import identity
    from contractmap.scanner.local import scan_local

    path = tmp_path / "combined.json"
    unit = {
        "abi": [
            {"type": "function", "name": "item", "inputs": [], "outputs": []},
            {"type": "function", "name": "item", "inputs": [{"type": "uint256"}], "outputs": []},
            {"type": "constructor", "inputs": []},
            {"type": "fallback"},
            {"type": "receive"},
        ]
    }
    path.write_text(json.dumps({"contracts": {f"C{i}.sol:C{i}": unit for i in range(50)}}))
    seen = []
    original = identity.keccak_hex

    def counted(data: bytes):
        seen.append(data)
        return original(data)

    monkeypatch.setattr(identity, "keccak_hex", counted)
    for _ in range(2):
        seen.clear()
        report = scan_local(path, Settings())
        assert len(report.functions) == 250
        assert len(seen) == len(set(seen)) == 5
        for f in report.functions:
            digest = keccak_hex(f.signature.encode())
            assert f.id == f"function:{f.contract_id}:{digest[:12]}"
            assert f.selector == ("0x" + digest[:8] if f.name == "item" else None)
