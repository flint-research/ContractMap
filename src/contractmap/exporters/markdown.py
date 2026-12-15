"""Markdown reports, for pull request comments, issues and audit notes."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable

from contractmap.diff import AnalysisDiff
from contractmap.exporters.terminal import ACCESS_STYLE
from contractmap.models import (
    AccessRestriction,
    AnalysisResult,
    FunctionModel,
    Mutability,
    ProxyKind,
)

_SPECIAL = re.compile(r"[\r\n|<>&`\[\]\\\\]")
_ESCAPES = str.maketrans(
    {
        "\n": " ",
        "\r": " ",
        "|": r"\|",
        "<": "&lt;",
        ">": "&gt;",
        "&": "&amp;",
        "`": "&#96;",
        "[": "&#91;",
        "]": "&#93;",
        "\\": "&#92;",
    }
)


def _cell(value: str) -> str:
    return value.translate(_ESCAPES) if _SPECIAL.search(value) else value


def _code(value: str) -> str:
    # Inside a code span Markdown does not interpret HTML or links.
    clean = value.replace("\n", " ").replace("\r", " ").replace("|", r"\|")
    if "`" in clean:
        fence = "`" * (1 + max(map(len, re.findall(r"`+", clean))))
        return f"{fence} {clean} {fence}"
    return f"`{clean}`"


def _table(header: list[str], rows: Iterable[tuple[str, ...]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    lines.append("")
    return lines


def _who(function: FunctionModel) -> str:
    if function.access.restriction is AccessRestriction.NONE_IDENTIFIED:
        return "anyone"
    if function.access.roles:
        return ", ".join(function.access.roles)
    return ", ".join(function.access.modifiers) or "-"


def to_markdown(result: AnalysisResult) -> str:
    entries = result.entry_points()
    counts = Counter(f.contract_id for f in entries)
    names = {c.id: c.name for c in result.contracts}
    details: list[str] = []
    if result.chain.chain_id is not None:
        details += [f"chain {result.chain.chain_id}", f"block {result.chain.block_number}"]
    if result.target.build_system:
        details.append(_cell(result.target.build_system))
    if result.metadata.compiler:
        details.append(f"solc {_cell(result.metadata.compiler)}")
    lines = [
        f"# ContractMap: {_code(result.target.identifier)}",
        "",
        " · ".join(details),
        "",
        f"{len(result.contracts)} contracts, {len(entries)} entry points, "
        f"{len(result.observations)} observations.",
        "",
    ]
    if not result.metadata.analysis_complete:
        lines += ["> **Partial analysis.** Check the warnings for missing data.", ""]

    lines += ["## Contracts", ""]
    rows = []
    for contract in result.contracts:
        proxy = "-"
        if contract.proxy is not None and contract.proxy.kind != ProxyKind.UNKNOWN:
            proxy = contract.proxy.kind.value
        rows.append(
            (
                _cell(contract.name),
                contract.kind.value,
                contract.address or "-",
                proxy,
                str(counts[contract.id]),
            )
        )
    lines += _table(["contract", "kind", "address", "proxy", "entry points"], rows)

    # View and pure functions cannot change state, so they are left out.
    changing = [
        f
        for f in result.deployable_entry_points(entries=entries)
        if f.mutability not in (Mutability.VIEW, Mutability.PURE) and not f.is_constructor
    ]
    if changing:
        lines += ["## State-changing entry points", ""]
        lines += _table(
            ["function", "access", "who can call", "writes", "declared in"],
            (
                (
                    _code(f"{names.get(f.contract_id, '?')}.{f.signature}"),
                    ACCESS_STYLE[f.access.restriction][0],
                    _cell(_who(f)),
                    _cell(", ".join(f.writes)) if f.writes else "-",
                    _cell(f.declared_in) if f.declared_in else "-",
                )
                for f in changing
            ),
        )

    if result.observations:
        lines += ["## Observations", ""]
        lines += _table(
            ["contract", "finding", "functions", "resolution"],
            (
                (
                    _cell(names.get(o.subject, "-")),
                    _cell(o.title),
                    _cell(", ".join(e.detail for e in o.evidence if e.kind == "function")) or "-",
                    o.resolution.value,
                )
                for o in result.observations_by_priority()
            ),
        )

    if result.warnings:
        lines += ["## Warnings", ""]
        lines += [f"- {_cell(w.message)}" for w in result.warnings] + [""]
    return "\n".join(lines)


def diff_to_markdown(changes: AnalysisDiff) -> str:
    lines = ["# ContractMap diff", ""]
    lines += [f"> {_cell(caveat)}" for caveat in changes.caveats]
    if changes.caveats:
        lines.append("")
    if not changes.changes:
        return "\n".join([*lines, "No architectural changes.", ""])
    lines += [f"{len(changes.changes)} change(s).", ""]
    lines += _table(
        ["change", "category", "subject", "before", "after"],
        (
            (
                e.kind.value,
                e.category.value,
                _cell(e.label),
                _cell(e.before or "-"),
                _cell(e.after or "-"),
            )
            for e in changes.significant()
        ),
    )
    return "\n".join(lines)
