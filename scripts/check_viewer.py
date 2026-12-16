"""Browser smoke test for the packaged offline viewer. Requires Playwright and Chromium."""

from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from contractmap.exporters.html import to_html
from contractmap.models import AnalysisResult, ContractModel, FunctionModel, Metadata, TargetInfo


def large_report() -> str:
    result = AnalysisResult(
        target=TargetInfo(kind="local", identifier="__DATA__ <example>"),
        metadata=Metadata(tool_version="test", generated_at=""),
        contracts=[ContractModel(id="one", name="Example")],
        functions=[
            FunctionModel(
                id=f"f{i}", name=f"item{i:03}", signature=f"item{i:03}()", contract_id="one"
            )
            for i in range(215)
        ],
    )
    return to_html(result)


def check(chromium: str | None) -> None:
    with tempfile.TemporaryDirectory() as directory, sync_playwright() as driver:
        report = Path(directory) / "report.html"
        report.write_text(large_report(), encoding="utf-8")
        browser = driver.chromium.launch(executable_path=chromium)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, offline=True)
        errors: list[str] = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on(
            "request", lambda req: errors.append(req.url) if req.url.startswith("http") else None
        )
        page.goto(report.as_uri())
        rows = page.locator(".ledger tbody tr")
        expect(rows).to_have_count(100)
        expect(rows.nth(99)).to_contain_text("item099")
        page.get_by_role("button", name="Next").first.click()
        expect(rows.first).to_contain_text("item100")
        page.get_by_role("button", name="Next").first.click()
        expect(rows).to_have_count(15)
        page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
        expect(rows).to_have_count(215)
        page.evaluate("window.dispatchEvent(new Event('afterprint'))")
        expect(rows).to_have_count(15)
        page.locator("#search").fill("item117")
        expect(rows).to_have_count(1)
        rows.first.click()
        expect(page.locator("#detail h2")).to_contain_text("item117")
        page.locator("#tab-map").click()
        expect(page.locator("#viewport .plot")).to_have_count(215)
        page.locator("#tab-register").click()
        page.get_by_role("button", name="Clear filters").first.click()
        expect(rows).to_have_count(100)
        page.goto(report.as_uri() + "#C1.215")
        page.reload()
        expect(page.locator("tr[aria-selected=true]")).to_contain_text("item214")
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.body.scrollWidth <= innerWidth")
        browser.close()
        if errors:
            raise RuntimeError("\n".join(errors))
        print("Offline viewer passed paging, print, search, map, deep-link and mobile checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", help="Path to a local Chromium executable")
    check(parser.parse_args().chromium)
