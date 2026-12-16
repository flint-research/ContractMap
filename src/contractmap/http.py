"""Small bounded reader shared by the read-only HTTP clients."""

from __future__ import annotations

import httpx


class ResponseTooLarge(Exception):
    pass


async def read_bounded(response: httpx.Response, limit: int) -> bytearray:
    """Check decoded bytes while streaming, including responses without Content-Length."""

    data = bytearray()
    async for chunk in response.aiter_bytes():
        if len(data) + len(chunk) > limit:
            raise ResponseTooLarge("response exceeded the configured size limit")
        data.extend(chunk)
    return data
