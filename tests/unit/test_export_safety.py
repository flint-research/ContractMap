"""Values in analyses stay data when reports are shared."""

from __future__ import annotations

import base64
import hashlib
import json

from contractmap.exporters.html import to_html
from contractmap.exporters.markdown import to_markdown
from contractmap.exporters.terminal import render_summary
from contractmap.models import AnalysisResult, WarningItem


def test_template_tokens_and_script_text_round_trip(foundry_result: AnalysisResult) -> None:
    result = foundry_result.model_copy(deep=True)
    identifier = "__SCRIPT__ __STYLE__ __DATA__ <!-- <script> </ScRiPt> &"
    result.target.identifier = identifier
    page = to_html(result)
    raw = page.split('<script id="analysis" type="application/json">')[1].split("</script>")[0]
    assert "<" not in raw
    assert json.loads(raw)["target"]["identifier"] == identifier
    assert page.count("<script>") == 1
    script = page.split("<script>")[1].split("</script>")[0]
    fingerprint = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{fingerprint}'" in page
    assert "default-src 'none'" in page


def test_markdown_preserves_rows_and_bounds_code_spans(foundry_result: AnalysisResult) -> None:
    result = foundry_result.model_copy(deep=True)
    result.target.identifier = "dir`name"
    result.warnings.append(WarningItem(code="warning", message="plain\r\n![link](file)<b>|text"))
    text = to_markdown(result)
    assert "`` dir`name ``" in text
    assert "![link]" not in text and "<b>" not in text
    assert r"&lt;b&gt;\|text" in text


def test_terminal_treats_names_as_literal_text(foundry_result: AnalysisResult) -> None:
    result = foundry_result.model_copy(deep=True)
    result.contracts[0].name = "[/bad]"
    assert "[/bad]" in render_summary(result)
