"""DI-CANONICAL-JSON-1 — the authoritative canonical serialization contract.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

This module is part of the Trusted Computing Base. Every ledger hash, state head,
checkpoint hash and credential signature in DI-RUNTIME 0.1.x is derived from bytes
produced here. It therefore does not use ``json.dumps``: the standard library encoder
silently accepts values (floats, NaN, non-string keys via ``skipkeys``) whose textual
representation is not stable across implementations. DI-SPEC v0.6.1 requires that
unsupported non-canonical values fail explicitly, so the encoder is written by hand.

DI-CANONICAL-JSON-1 rules
-------------------------
1.  Output encoding is UTF-8 without a byte order mark.
2.  The only permitted value types are: object (``dict`` with ``str`` keys),
    array (``list``), string (``str``), integer (``int``, excluding ``bool``),
    boolean (``bool``) and null (``None``).
3.  Explicitly rejected: ``float``, ``Decimal``, ``complex``, ``bytes``, ``set``,
    ``tuple``, ``NaN``, ``Infinity``, non-``str`` object keys, integers outside the
    signed 64-bit range, and strings containing unpaired UTF-16 surrogates.
    Rejection raises :class:`CanonicalizationError`; it is never silently coerced.
4.  Object members are emitted in ascending order of their key's Unicode code
    points. Duplicate keys are impossible because the input is a ``dict``.
5.  No whitespace is emitted between any tokens. The separators are exactly
    ``,`` and ``:``.
6.  Strings are delimited by ``"``. Only ``"``, ``\\`` and the C0 control range
    U+0000..U+001F are escaped. Within that range the two-character forms
    ``\\b \\t \\n \\f \\r`` are used where they exist and ``\\u00xx`` with
    lowercase hexadecimal digits otherwise. ``/`` is never escaped. Every other
    character, including all non-ASCII characters, is emitted literally as UTF-8.
7.  Integers use the minimal decimal representation: an optional leading ``-``,
    then digits without leading zeros. Zero is ``0``. ``+`` is never emitted.
8.  Booleans are ``true`` and ``false``. Null is ``null``.
9.  The empty object is ``{}`` and the empty array is ``[]``.

Rule 3's rejection of floating point is deliberate and load-bearing. A canonical
history whose hashes depend on platform float formatting is not a canonical history.
Durations are therefore carried as integer nanoseconds throughout the runtime, and
any quantity that is genuinely fractional must be encoded by the caller as an exact
string or as an integer with a declared unit before it reaches this module.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Final

SERIALIZATION_FORMAT: Final[str] = "DI-CANONICAL-JSON-1"
ZERO_HASH: Final[str] = "0" * 64
HASH_ALGORITHM: Final[str] = "sha256"

INT64_MIN: Final[int] = -(2**63)
INT64_MAX: Final[int] = 2**63 - 1

_SHORT_ESCAPES: Final[dict[int, str]] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


class CanonicalizationError(ValueError):
    """Raised when a value cannot be represented in DI-CANONICAL-JSON-1.

    This is a hard failure by design. Accepting a value the contract does not
    define would make the resulting hash unreproducible, which would in turn make
    the ledger chain unverifiable.
    """


def _fail(path: str, message: str) -> "CanonicalizationError":
    location = path or "<root>"
    return CanonicalizationError(f"{location}: {message}")


def _encode_string(value: str, path: str, out: list[str]) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _fail(
            path,
            "string contains an unpaired UTF-16 surrogate and has no UTF-8 encoding",
        ) from exc

    out.append('"')
    start = 0
    for index, char in enumerate(value):
        code = ord(char)
        if code > 0x1F and code != 0x22 and code != 0x5C:
            continue
        if start != index:
            out.append(value[start:index])
        short = _SHORT_ESCAPES.get(code)
        out.append(short if short is not None else f"\\u{code:04x}")
        start = index + 1
    if start != len(value):
        out.append(value[start:])
    out.append('"')


def _encode(value: Any, path: str, out: list[str], depth: int) -> None:
    if depth > 256:
        raise _fail(path, "value nesting exceeds the canonical depth limit of 256")

    if value is None:
        out.append("null")
        return

    # bool must be tested before int: in Python bool is a subclass of int, and
    # emitting True as 1 would silently change the meaning of a stored fact.
    if value is True:
        out.append("true")
        return
    if value is False:
        out.append("false")
        return

    if isinstance(value, int):
        if not INT64_MIN <= value <= INT64_MAX:
            raise _fail(path, f"integer {value} is outside the signed 64-bit range")
        # Formatted from the base integer value rather than via str(value). An int
        # subclass may override __str__, and str() would dispatch to it, emitting
        # whatever that method returns straight into the document. Subclasses such as
        # IntEnum are accepted, but only their integer value is ever written.
        out.append(format(int(value), "d"))
        return

    if isinstance(value, str):
        _encode_string(value, path, out)
        return

    if isinstance(value, list):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _encode(item, f"{path}[{index}]", out, depth + 1)
        out.append("]")
        return

    if isinstance(value, dict):
        keys = list(value.keys())
        for key in keys:
            if not isinstance(key, str):
                raise _fail(
                    path,
                    f"object key {key!r} is {type(key).__name__}; only string keys are canonical",
                )
        out.append("{")
        for index, key in enumerate(sorted(keys)):
            if index:
                out.append(",")
            _encode_string(key, path, out)
            out.append(":")
            _encode(value[key], f"{path}.{key}" if path else key, out, depth + 1)
        out.append("}")
        return

    if isinstance(value, float):
        raise _fail(
            path,
            "float values are not canonical; encode durations as integer nanoseconds "
            "or the quantity as an exact decimal string",
        )

    raise _fail(path, f"type {type(value).__name__} has no DI-CANONICAL-JSON-1 representation")


def canonical_text(value: Any) -> str:
    """Return the canonical text form of ``value``."""

    out: list[str] = []
    _encode(value, "", out, 0)
    return "".join(out)


def canonical_bytes(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes of ``value``."""

    return canonical_text(value).encode("utf-8")


def sha256_hex(value: Any) -> str:
    """Return the lowercase hex SHA-256 digest of the canonical bytes of ``value``."""

    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def digest_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of raw bytes."""

    return hashlib.sha256(data).hexdigest()


def is_canonical_text(data: str) -> bool:
    """Return True when ``data`` is already exactly canonical.

    The check is a round trip: the text is parsed with a strict decoder and then
    re-encoded. Any difference means the input carried non-canonical whitespace,
    key ordering, escaping or number formatting.
    """

    try:
        parsed = decode_canonical(data)
    except (CanonicalizationError, ValueError):
        return False
    return canonical_text(parsed) == data


def _reject_float(_: str) -> Any:
    raise CanonicalizationError(
        "canonical documents must not contain floating point numbers"
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise CanonicalizationError(f"duplicate object key {key!r} in canonical document")
        seen[key] = value
    return seen


def decode_canonical(data: str | bytes) -> Any:
    """Parse canonical JSON text, rejecting constructs the contract forbids.

    This is the read side of the contract. It refuses floats, duplicate keys and
    the JSON extensions ``NaN``/``Infinity``/``-Infinity`` that Python's decoder
    accepts by default.
    """

    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalizationError("canonical bytes must be valid UTF-8") from exc
    else:
        text = data

    if text.startswith("﻿"):
        raise CanonicalizationError("canonical documents must not carry a byte order mark")

    try:
        return json.loads(
            text,
            parse_float=_reject_float,
            parse_constant=_reject_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except json.JSONDecodeError as exc:
        raise CanonicalizationError(f"not valid JSON: {exc}") from exc


def strict_decode(data: str | bytes, *, label: str = "document") -> Any:
    """Parse a document that must already be exactly canonical.

    :func:`decode_canonical` refuses floats, duplicate keys and the JSON extensions,
    but it still accepts a document that merely *parses* -- one with extra whitespace,
    unsorted keys, or unnecessary escapes. For anything authoritative that is not
    enough: two byte sequences that decode to the same value would hash differently,
    so accepting both means accepting that a document's identity is ambiguous.

    This function therefore round-trips: parse, re-encode, and require the result to be
    byte-identical to the input. Protocol frames, the root authority envelope, the
    capability policy and every backup manifest go through here. Only the legacy
    DI-RUNTIME 0.1.0 import path, which reads data written before this contract
    existed, uses the permissive reader.
    """

    text = data.decode("utf-8") if isinstance(data, bytes) else data
    parsed = decode_canonical(text)
    recoded = canonical_text(parsed)
    if recoded != text:
        raise CanonicalizationError(
            f"{label} is valid JSON but is not in canonical form, so its identity would be "
            "ambiguous. Re-encode it with DI-CANONICAL-JSON-1 before presenting it as "
            "authoritative."
        )
    return parsed


def assert_canonicalizable(value: Any, *, label: str = "value") -> None:
    """Raise :class:`CanonicalizationError` if ``value`` cannot be canonicalized.

    Used at record construction boundaries so that a malformed payload is rejected
    where it is created rather than at hashing time, when the transaction is
    already partly assembled.
    """

    try:
        canonical_text(value)
    except CanonicalizationError as exc:
        raise CanonicalizationError(f"{label} is not canonical: {exc}") from exc
