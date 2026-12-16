"""Stable graph identities.

Identifiers must survive re-scans and reorderings so ``diff`` compares meaning,
not array positions. Contract identity is the deployment identity when an address
is known, and the source unit otherwise.
"""

from __future__ import annotations

from collections.abc import Callable

from contractmap.evm.hashing import keccak_hex


def contract_id(
    address: str | None, chain_id: int | None, source_name: str | None, name: str
) -> str:
    if address:
        chain = chain_id if chain_id is not None else 0
        return f"contract:{chain}:{address.lower()}"
    unit = source_name or "local"
    return f"contract:src:{unit}:{name}"


def signature_hash(signature: str) -> str:
    return keccak_hex(signature.encode())


def function_keys(
    owner: str, signature: str, hash_signature: Callable[[str], str] = signature_hash
) -> tuple[str, str]:
    """The graph ID and ABI selector are prefixes of the same Keccak digest."""
    digest = hash_signature(signature)
    return f"function:{owner}:{digest[:12]}", "0x" + digest[:8]


def function_id(owner: str, signature: str) -> str:
    return function_keys(owner, signature)[0]


def role_id(owner: str | None, name: str) -> str:
    scope = owner or "global"
    return f"role:{scope}:{name}"


def external_target_id(address: str | None, hint: str) -> str:
    if address:
        return f"external:{address.lower()}"
    return f"external:unresolved:{keccak_hex(hint.encode())[:12]}"


def file_digest(content: str) -> str:
    return "sha256:" + keccak_hex(content.encode())
