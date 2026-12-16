"""Bounds and failure handling for untrusted input. All HTTP is mocked."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from contractmap.cli import app
from contractmap.config import Limits, Settings, SourceConfig, load_env_file
from contractmap.evm import abi
from contractmap.evm.hashing import address_from_word, is_address, is_hex_data
from contractmap.rpc.client import BudgetExceeded, RpcClient, RpcError
from contractmap.scanner.remote import scan_address
from contractmap.sources import verified

URL = "https://rpc.invalid/"
ADDRESS = "0x" + "01" * 20


async def test_budget_counts_physical_retries() -> None:
    with respx.mock:
        route = respx.post(URL).respond(503)
        async with RpcClient(URL, limits=Limits(max_requests=1)) as client:
            with pytest.raises(BudgetExceeded):
                await client.get_chain_id()
            assert route.call_count == client.stats.requests == 1
            assert client.stats.retries == 0


async def test_budget_cannot_be_oversubscribed_by_waiters() -> None:
    async def reply(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x1"})

    with respx.mock:
        route = respx.post(URL).mock(side_effect=reply)
        async with RpcClient(URL, limits=Limits(max_requests=1, concurrency=1)) as client:
            results = await asyncio.gather(
                *(client.block_number() for _ in range(10)), return_exceptions=True
            )
            assert route.call_count == client.stats.requests == 1
            assert sum(isinstance(r, BudgetExceeded) for r in results) == 9


async def test_budget_before_root_returns_partial_result() -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x1"})

    settings = Settings(rpc_url=URL, limits=Limits(max_requests=2))
    with respx.mock:
        route = respx.post(URL).mock(side_effect=reply)
        result = await scan_address(ADDRESS, settings)
    assert route.call_count == 2
    assert not result.metadata.analysis_complete
    assert not result.contracts
    assert "request_budget" in {w.code for w in result.warnings}


async def test_unpinned_reads_do_not_cache_latest() -> None:
    def reply(request: httpx.Request) -> httpx.Response:
        i = json.loads(request.content)["id"]
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": i, "result": f"0x0{i}"})

    with respx.mock:
        route = respx.post(URL).mock(side_effect=reply)
        async with RpcClient(URL) as client:
            assert await client.get_code(ADDRESS) != await client.get_code(ADDRESS)
            client.pin_block(0)
            assert await client.get_code(ADDRESS) == await client.get_code(ADDRESS)
            assert route.call_count == 3


async def test_rejects_mismatched_response_id() -> None:
    with respx.mock:
        respx.post(URL).respond(json={"jsonrpc": "2.0", "id": 99, "result": "0x1"})
        async with RpcClient(URL) as client:
            with pytest.raises(RpcError, match="mismatched"):
                await client.get_chain_id()


async def test_provider_error_does_not_echo_credentials() -> None:
    with respx.mock:
        respx.post(URL).respond(
            json={"jsonrpc": "2.0", "id": 1, "error": {"code": 1, "message": "secret"}}
        )
        async with RpcClient(URL) as client:
            with pytest.raises(RpcError) as error:
                await client.get_chain_id()
        assert "secret" not in str(error.value)


class Chunks(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"1234"
        yield b"5"
        pytest.fail("read past configured limit")


async def test_stream_stops_at_limit() -> None:
    with respx.mock:
        respx.post(URL).mock(return_value=httpx.Response(200, stream=Chunks()))
        async with RpcClient(URL, limits=Limits(max_response_bytes=4)) as client:
            with pytest.raises(RpcError, match="size limit"):
                await client.get_chain_id()


@pytest.mark.parametrize("provider", ["etherscan", "sourcify"])
async def test_source_response_limits(provider: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verified, "MAX_SOURCE_BYTES", 4)
    config = SourceConfig(
        etherscan=provider == "etherscan", sourcify=provider == "sourcify", etherscan_api_key="key"
    )
    with respx.mock:
        respx.get().mock(return_value=httpx.Response(200, stream=Chunks()))
        result, warnings = await verified.fetch_verified(ADDRESS, 1, config)
    assert result is None
    assert warnings == [f"{provider} response exceeded the size limit"]


@pytest.mark.parametrize("suffix", ["?key=secret", "#secret", "/secret"])
def test_redaction_removes_credentials(suffix: str) -> None:
    settings = Settings(rpc_url="https://person:secret@[::1]:8545" + suffix)
    assert settings.redacted_rpc() == "https://[::1]:8545/…"


def test_project_env_cannot_change_executable_or_http_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = tmp_path / ".env"
    names = ("PATH", "SVM_HOME", "HTTPS_PROXY", "LD_PRELOAD", "CONTRACTMAP_DEBUG")
    for key in names:
        monkeypatch.delenv(key, raising=False)
    env.write_text("".join(f"{key}=ignored\n" for key in names), encoding="utf-8")
    assert not load_env_file(env)
    assert all(key not in os.environ for key in names)


@pytest.mark.parametrize(
    ("flag", "value"),
    [("--concurrency", "0"), ("--max-nodes", "-1"), ("--timeout", "nan"), ("--depth", "-1")],
)
def test_invalid_limits_are_input_errors(flag: str, value: str) -> None:
    result = CliRunner().invoke(app, ["scan", "tests/fixtures/foundry", flag, value])
    assert result.exit_code == 2
    assert flag in result.stderr


@pytest.mark.parametrize("offset", [0, 1, 33, 64, 2**256 - 1])
def test_bad_dynamic_offsets_are_rejected(offset: int) -> None:
    malformed = "0x" + abi.uint_word(offset) + abi.uint_word(0)
    assert abi.decode_address_array(malformed) is None
    assert abi.decode_bytes4_array(malformed) is None
    assert abi.decode_string(malformed) is None


def test_non_hex_and_truncated_values_are_rejected() -> None:
    assert not is_address(ADDRESS + "\n")
    assert not is_hex_data("0xa\n")
    assert address_from_word("0x" + "z" * 64) is None
    assert abi.decode_string("0x" + "z" * 128) is None
    assert abi.decode_uint("0x" + abi.uint_word(5) + "f") is None
