"""Ordered analysis JSON with bounded batches of top-level records."""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Literal

import orjson
from pydantic import TypeAdapter

if TYPE_CHECKING:
    from contractmap.models import AnalysisResult

Style = Literal["canonical", "compact", "pretty", "html"]
_BATCH = 256


@lru_cache(maxsize=32)
def _adapter(annotation: Any) -> TypeAdapter[Any]:
    # Only cache the schema, never data from the report.
    return TypeAdapter(annotation)


def _encode_batch(records: list[dict[str, Any]], style: Style, encoder: json.JSONEncoder) -> str:
    """Return the array contents with the outer report's indentation."""
    # The standard encoder defines whitespace in HTML and numeric spelling
    # for digest input. Keep it for all confidence values in canonical JSON.
    native = style != "html"
    if "confidence" in records[0]:
        native = style == "pretty" and all(
            r["confidence"] == 0 or 1e-4 <= abs(r["confidence"]) < 1e16 for r in records
        )

    if native:
        options = orjson.OPT_SORT_KEYS
        if style == "pretty":
            options |= orjson.OPT_INDENT_2
        try:
            text = orjson.dumps(records, option=options).decode()
        except orjson.JSONEncodeError:
            # The schema permits integers wider than orjson's 64-bit limit.
            text = encoder.encode(records)
    else:
        text = encoder.encode(records)
    if style == "pretty":
        # Strip "[\n" and "\n]". Newlines in strings are already escaped.
        return "  " + text[2:-2].replace("\n", "\n  ")
    return text[1:-1]


def analysis_chunks(result: AnalysisResult, style: Style) -> Iterator[str]:
    """Encode the sorted report. Only digest input omits run-specific fields."""
    ordered = result.sorted_copy(deep=False)
    pretty = style == "pretty"
    separator = ",\n" if pretty else ", " if style == "html" else ","
    colon = ": " if style in ("pretty", "html") else ":"
    encoder = json.JSONEncoder(
        ensure_ascii=False,
        sort_keys=True,
        indent=2 if pretty else None,
        separators=None if pretty else (separator, colon),
    )

    # Ask Pydantic for JSON conversions on the header, including arbitrary
    # metadata.limits values. Record fields are JSON primitives or StrEnums.
    fields = type(ordered).model_fields
    lists = {name for name in fields if isinstance(getattr(ordered, name), list)}
    exclude: dict[str, Any] = dict.fromkeys(lists, True)
    if style == "canonical":
        exclude.update(metadata=True, target={"resolved_paths"})
    header = ordered.model_dump(mode="json", exclude=exclude)
    if style == "html":
        header["observation_order"] = [o.id for o in result.observations_by_priority()]

    yield "{\n" if pretty else "{"
    for index, name in enumerate(sorted(header.keys() | lists)):
        if index:
            yield separator
        yield ("  " if pretty else "") + encoder.encode(name) + colon
        if name in header:
            text = encoder.encode(header[name])
            yield text.replace("\n", "\n  ") if pretty else text
            continue

        items = getattr(ordered, name)
        if not items:
            yield "[]"
            continue
        annotation: Any = fields[name].annotation
        adapter = _adapter(annotation)
        yield "[\n" if pretty else "["
        for start in range(0, len(items), _BATCH):
            if start:
                yield separator
            rows = adapter.dump_python(items[start : start + _BATCH], mode="python")
            yield _encode_batch(rows, style, encoder)
        yield "\n  ]" if pretty else "]"
    yield "\n}" if pretty else "}"
