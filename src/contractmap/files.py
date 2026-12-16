"""File publication for complete or streamed reports."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from tempfile import NamedTemporaryFile


def write_report(path: Path, text: str | Iterable[str]) -> None:
    """Publish a complete file in one rename, leaving prior results intact on failure."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            chunks = (text,) if isinstance(text, str) else text
            for chunk in chunks:
                stream.write(chunk.encode("utf-8"))
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
