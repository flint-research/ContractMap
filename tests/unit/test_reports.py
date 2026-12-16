"""Saved analyses, semantic comparison and CI exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from contractmap.cli import app
from contractmap.diff import DiffCategory, compare
from contractmap.errors import InputError
from contractmap.exporters.json_export import to_json
from contractmap.models import (
    AnalysisResult,
    Mutability,
    ProxyInfo,
    Resolution,
    StorageEntry,
    Visibility,
    WarningItem,
)
from contractmap.reports import verify, write_report

RUNNER = CliRunner()


def save(result: AnalysisResult, path: Path) -> str:
    result.metadata.digest = result.digest()
    path.write_text(to_json(result), encoding="utf-8")
    return str(path)


@pytest.fixture
def saved(foundry_result: AnalysisResult, tmp_path: Path) -> str:
    return save(foundry_result.model_copy(deep=True), tmp_path / "source.json")


def test_render_offline_in_one_pass(saved: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def disallow(*args, **kwargs):
        pytest.fail("render must not load project settings or run a scan")

    monkeypatch.setattr("contractmap.config.Settings.from_env", disallow)
    monkeypatch.setattr("contractmap.scanner.local.scan_local", disallow)
    monkeypatch.setattr("contractmap.scanner.remote.scan_address", disallow)
    paths = [tmp_path / f"report.{suffix}" for suffix in ("md", "html", "svg", "dot", "json")]
    args = ["render", saved, "-q"]
    for path in paths:
        args += ["-o", str(path)]
    result = RUNNER.invoke(app, args)
    assert result.exit_code == 0 and not result.stdout
    for path, marker in zip(
        paths, ["# ContractMap", "<!doctype", "<svg", "digraph", "{"], strict=True
    ):
        assert path.read_text(encoding="utf-8").startswith(marker)
    assert json.loads(paths[-1].read_bytes()) == json.loads(Path(saved).read_bytes())
    assert RUNNER.invoke(app, ["validate", str(paths[-1])]).exit_code == 0


def test_reports_do_not_overwrite_inputs_or_duplicate_destinations(saved: str, tmp_path: Path):
    original = Path(saved).read_bytes()
    out = str(tmp_path / "report.html")
    for args in (
        ["render", saved, "-o", out, "-o", saved],
        ["render", saved, "-o", out, "-o", out],
        ["render", saved, "-o", out, "-o", out + ".md", "-f", "json"],
        ["diff", saved, saved, "-o", saved],
        ["scan", saved, "-o", saved],
    ):
        assert RUNNER.invoke(app, args).exit_code == 2
    assert Path(saved).read_bytes() == original
    assert not Path(out).exists()


def test_failed_write_preserves_previous_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "result.md"
    path.write_text("prior", encoding="utf-8")

    def fail(*args):
        raise OSError("rename failed")

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(OSError):
        write_report(path, "next")
    assert path.read_text(encoding="utf-8") == "prior"
    assert list(tmp_path.iterdir()) == [path]


def test_validate_and_strict_diff_reject_stale_digest(saved: str, tmp_path: Path):
    payload = json.loads(Path(saved).read_bytes())
    payload["functions"][0]["outputs"] = ["string"]
    changed = tmp_path / "changed.json"
    changed.write_text(json.dumps(payload), encoding="utf-8")
    for args in (["validate", str(changed)], ["diff", saved, str(changed), "--strict"]):
        result = RUNNER.invoke(app, args)
        assert result.exit_code == 2
        assert "digest mismatch" in result.stderr
    assert RUNNER.invoke(app, ["diff", saved, str(changed), "--exit-code"]).exit_code == 1


@pytest.mark.parametrize(
    "kind", ["contracts", "functions", "nodes", "roles", "edges", "observations"]
)
def test_duplicate_ids_are_rejected(foundry_result: AnalysisResult, kind: str) -> None:
    result = foundry_result.model_copy(deep=True)
    records = getattr(result, kind)
    records.append(records[0])
    with pytest.raises(InputError, match="duplicate"):
        verify(result)


def test_dangling_edges_are_rejected(foundry_result: AnalysisResult) -> None:
    result = foundry_result.model_copy(deep=True)
    result.edges[0].target = "missing"
    with pytest.raises(InputError, match="endpoint"):
        verify(result)


def test_partial_precedes_change_exit_status(saved: str, tmp_path: Path) -> None:
    partial = str(tmp_path / "partial.json")
    assert (
        RUNNER.invoke(
            app, ["scan", "tests/fixtures/foundry", "--max-nodes", "1", "-o", partial, "-q"]
        ).exit_code
        == 4
    )
    for args in (
        ["validate", partial],
        ["render", partial, "-f", "markdown"],
        ["diff", saved, partial, "--exit-code", "--strict"],
    ):
        assert RUNNER.invoke(app, args).exit_code == 4
    assert RUNNER.invoke(app, ["diff", saved, partial, "--exit-code"]).exit_code == 1


def test_chain_and_block_zero_are_preserved(
    foundry_result: AnalysisResult, tmp_path: Path, saved: str
) -> None:
    changed = foundry_result.model_copy(deep=True)
    changed.chain.chain_id = changed.chain.block_number = 0
    diff = compare(foundry_result, changed)
    assert diff.after.chain_id == diff.after.block_number == 0
    assert not diff.comparable
    newer = save(changed, tmp_path / "new.json")
    assert RUNNER.invoke(app, ["diff", saved, newer, "--strict"]).exit_code == 2


def test_same_identity_changes_and_fail_on(
    foundry_result: AnalysisResult, tmp_path: Path, saved: str
) -> None:
    changed = foundry_result.model_copy(deep=True)
    item = next(f for f in changed.functions if f.signature == "setFee(uint256)")
    item.mutability = Mutability.PAYABLE
    item.visibility = Visibility.PRIVATE
    item.outputs = ["bool"]
    item.writes = ["another"]
    item.calls_external = not item.calls_external
    item.declared_in = "AnotherContract"
    item.access.modifiers = ["anotherGuard"]
    item.selector = "0x12345678"
    diff = compare(foundry_result, changed)
    assert len(diff.changes) == len({e.id for e in diff.changes}) == 8
    assert diff.unchanged["functions"] == len(changed.functions) - 1
    assert diff.unchanged["access"] == len(changed.functions) - 1
    newer = save(changed, tmp_path / "new.json")
    args = ["diff", saved, newer, "-f", "json", "--strict", "--fail-on", "proxy"]
    excluded = RUNNER.invoke(app, args)
    assert excluded.exit_code == 0
    assert len(json.loads(excluded.stdout)["changes"]) == 8
    assert RUNNER.invoke(app, [*args, "--fail-on", "function"]).exit_code == 1
    assert RUNNER.invoke(app, [*args, "--exit-code"]).exit_code == 2


def test_other_records_change_without_changing_id(foundry_result: AnalysisResult) -> None:
    before = foundry_result.model_copy(deep=True)
    before.contracts[0].proxy = ProxyInfo(facets={"selector": "A"})
    after = before.model_copy(deep=True)
    after.contracts[0].proxy.facets["selector"] = "B"
    after.contracts[0].storage_layout.append(
        StorageEntry(label="item", slot="0", offset=0, type="bool")
    )
    after.roles[0].kind = "timelock"
    after.edges[0].resolution = Resolution.INFERRED
    after.observations[0].title += " updated"
    changes = compare(before, after)
    assert {e.category for e in changes.changes} == {
        DiffCategory.SELECTOR,
        DiffCategory.ROLE,
        DiffCategory.EDGE,
        DiffCategory.OBSERVATION,
        DiffCategory.CONTRACT,
    }
    for key in ("contracts", "roles", "edges", "observations"):
        assert changes.unchanged[key] == len(getattr(before, key)) - 1
    assert changes.unchanged["proxies"] == 0


def test_reordering_does_not_create_drift(foundry_result: AnalysisResult) -> None:
    before = foundry_result.model_copy(deep=True)
    before.functions[0].writes = ["b", "a"]
    before.contracts[0].libraries = ["A", "B"]
    after = before.model_copy(deep=True)
    after.functions[0].writes.reverse()
    after.contracts[0].libraries.reverse()
    after.functions.reverse()
    after.roles.reverse()
    after.edges.reverse()
    assert not compare(before, after).changes


def test_verbose_warnings_do_not_break_json_stdout(tmp_path: Path) -> None:
    artifact = tmp_path / "A.json"
    artifact.write_text('{"abi": []}', encoding="utf-8")
    result = RUNNER.invoke(app, ["scan", str(artifact), "-f", "json", "--verbose"])
    assert result.exit_code == 0
    warning = WarningItem.model_validate(json.loads(result.stdout)["warnings"][0])
    assert warning.code == "abi_only_artifact"
    assert warning.code in result.stderr


def test_scan_once_for_multiple_outputs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, foundry_result: AnalysisResult
):
    calls = []

    def scan(target, settings):
        calls.append(target)
        return foundry_result

    monkeypatch.setattr("contractmap.scanner.local.scan_local", scan)
    paths = [tmp_path / f"report.{suffix}" for suffix in ("md", "html", "json", "dot", "svg")]
    args = ["scan", ".", "--compact", "-q"]
    for path in paths:
        args += ["-o", str(path)]
    result = RUNNER.invoke(app, args)
    assert result.exit_code == 0 and not result.stdout
    assert calls == ["."]
    md, html, data, dot, svg = [p.read_text(encoding="utf-8") for p in paths]
    assert md.startswith("# ContractMap")
    assert html.startswith("<!doctype") and foundry_result.metadata.digest in html
    assert dot.startswith("digraph") and svg.startswith("<svg")
    assert data == to_json(foundry_result, indent=None)
    assert data.count("\n") == 1
    assert RUNNER.invoke(app, ["validate", str(paths[2])]).exit_code == 0


def test_compact_stdout_is_interchangeable_with_saved_json(saved: str, tmp_path: Path):
    result = RUNNER.invoke(app, ["render", saved, "-f", "json", "--compact"])
    assert result.exit_code == 0
    assert len(result.stdout.splitlines()) == 1
    assert json.loads(result.stdout) == json.loads(Path(saved).read_bytes())
    compact = tmp_path / "compact.json"
    compact.write_text(result.stdout, encoding="utf-8")
    assert compact.stat().st_size < Path(saved).stat().st_size
    args = ["diff", saved, str(compact), "--strict", "--exit-code"]
    assert RUNNER.invoke(app, args).exit_code == 0


def test_invalid_output_plan_precedes_scanning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def disallow(*args):
        pytest.fail("invalid report arguments must be rejected before scanning")

    monkeypatch.setattr("contractmap.scanner.local.scan_local", disallow)
    data = str(tmp_path / "report.json")
    page = str(tmp_path / "page.html")
    nested = str(tmp_path / "report.json" / "page.html")
    for args in (
        ["-o", page, "--compact"],
        ["-o", page, "-o", data, "-f", "json"],
        ["-o", data, "-o", data],
        ["-o", data, "-o", nested],
        ["-o", nested, "-o", data],
        ["-o", data, "-o", page + ".typo"],
    ):
        result = RUNNER.invoke(app, ["scan", ".", *args])
        assert result.exit_code == 2, result.output
    assert not list(tmp_path.iterdir())


def test_multiple_outputs_preserve_partial_status(tmp_path: Path):
    data = tmp_path / "partial.json"
    md = tmp_path / "partial.md"
    result = RUNNER.invoke(
        app,
        [
            "scan",
            "tests/fixtures/foundry",
            "--max-nodes",
            "1",
            "-o",
            str(data),
            "-o",
            str(md),
            "--compact",
            "-q",
        ],
    )
    assert result.exit_code == 4 and not result.stdout
    assert not json.loads(data.read_bytes())["metadata"]["analysis_complete"]
    assert md.exists()
    assert RUNNER.invoke(app, ["validate", str(data)]).exit_code == 4


@pytest.mark.parametrize(
    ("token", "replacement", "error"),
    [
        ('"analysis_complete": true', '"analysis_complete": "true"', "bool_type"),
        (
            '"analysis_complete": true',
            '"analysis_complete": false, "analysis_complete": true',
            "duplicate JSON",
        ),
        (
            '"tool": "contractmap"',
            r'"t\u006fol": "private", "tool": "contractmap"',
            "duplicate JSON",
        ),
        ('"confidence": 1.0', '"confidence": 3.0', "confidence"),
        ('"confidence": 1.0', '"confidence": NaN', "non-finite"),
    ],
)
def test_strict_commands_reject_ambiguous_values(
    saved: str, tmp_path: Path, token: str, replacement: str, error: str
):
    original = Path(saved).read_text(encoding="utf-8")
    assert token in original
    invalid = tmp_path / "invalid.json"
    invalid.write_text(original.replace(token, replacement, 1), encoding="utf-8")
    out = tmp_path / "invalid.html"
    for args in (
        ["validate", str(invalid)],
        ["render", str(invalid), "--strict", "-o", str(out)],
        ["diff", saved, str(invalid), "--strict"],
    ):
        result = RUNNER.invoke(app, args)
        assert result.exit_code == 2, result.output
        assert error in result.stderr
        assert "private" not in result.stderr
    assert not out.exists()


def test_strict_valid_render_preserves_metadata(saved: str, tmp_path: Path):
    target = tmp_path / "rendered.json"
    result = RUNNER.invoke(app, ["render", saved, "--strict", "-o", str(target)])
    assert result.exit_code == 0
    assert json.loads(target.read_bytes()) == json.loads(Path(saved).read_bytes())


def test_strict_does_not_change_legacy_confidence_loading(saved: str):
    from contractmap.reports import read_report

    path = Path(saved)
    data = json.loads(path.read_bytes())
    data["edges"][0]["confidence"] = 2
    path.write_text(json.dumps(data), encoding="utf-8")
    assert read_report(path).edges[0].confidence == 1
    with pytest.raises(InputError, match="confidence"):
        read_report(path, strict=True)
