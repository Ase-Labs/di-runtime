# DI-CANONICAL-JSON-1

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

Every ledger hash, state head, checkpoint hash and credential signature in DI-RUNTIME
0.1.x is computed over bytes produced by this encoding. It is therefore part of the
Trusted Computing Base and is specified here in full, independently of the
implementation in `src/di_runtime/canonical.py`.

An independent implementation that follows this document must produce byte-identical
output for every value the contract accepts.

---

## 1. Encoding

Output is UTF-8 without a byte order mark. A document that begins with U+FEFF is not
canonical and is rejected on read.

## 2. Permitted value types

Only these:

| Type | Python | JSON |
|---|---|---|
| object | `dict` with `str` keys | `{...}` |
| array | `list` | `[...]` |
| string | `str` | `"..."` |
| integer | `int`, excluding `bool` | `123` |
| boolean | `bool` | `true` / `false` |
| null | `None` | `null` |

## 3. Rejected values

Rejection raises `CanonicalizationError` and names the path of the offending value. It
is never a coercion, a substitution or a silent drop.

- floating point of any kind, including `NaN`, `Infinity` and `-Infinity`
- `Decimal`, `complex`
- `bytes`, `bytearray`
- `set`, `frozenset`, `tuple`
- object keys that are not `str`
- integers outside the signed 64-bit range `[-2^63, 2^63 - 1]`
- strings containing unpaired UTF-16 surrogates
- nesting deeper than 256 levels

### Why floating point is rejected

A canonical history whose hashes depend on platform float formatting is not a canonical
history. Two implementations that both "print the double correctly" can still disagree
on the shortest round-tripping representation, and a hash chain cannot tolerate that
disagreement.

The runtime therefore carries every duration as **integer nanoseconds**.
`ContinuityTime.monotonic_ns` is an `int`; `time.monotonic()` never reaches a hashed
record. A caller with a genuinely fractional quantity must encode it as an exact
decimal string or as an integer with a declared unit before it reaches the encoder.

## 4. Object member order

Members are emitted in ascending order of the key's Unicode code points. Because the
input is a `dict`, duplicate keys cannot occur on write; on read they are rejected.

Key order in the source value cannot change the output, and therefore cannot change any
hash:

```text
{"b":1,"a":2}  and  {"a":2,"b":1}   ->   {"a":2,"b":1}
```

## 5. Whitespace

None. The separators are exactly `,` and `:`, with no space before or after either, and
no newline anywhere.

## 6. Strings

Delimited by `"`. Exactly three groups of characters are escaped:

| Character | Output |
|---|---|
| `"` U+0022 | `\"` |
| `\` U+005C | `\\` |
| U+0008 | `\b` |
| U+0009 | `\t` |
| U+000A | `\n` |
| U+000C | `\f` |
| U+000D | `\r` |
| other U+0000–U+001F | `\u00xx`, lowercase hex |

Everything else is emitted literally as UTF-8, including all non-ASCII characters.

`/` is **not** escaped. `\uXXXX` escapes for non-control characters are **not** used.
Uppercase hex is **not** used.

```text
"grün"       ->  "grün"        (5 UTF-8 bytes inside the quotes)
"a/b"        ->  "a/b"
"a\nb"       ->  "a\nb"
"\x01"       ->  ""
```

## 7. Integers

Minimal decimal representation: an optional leading `-`, then digits with no leading
zeros. Zero is `0`. `+` is never emitted, and neither is an exponent.

## 8. Booleans and null

`true`, `false`, `null`. `bool` is tested before `int`, so `True` never serialises as
`1`, and `sha256(True) != sha256(1)`.

## 9. Empty containers

`{}` and `[]`.

---

## Hash construction

```text
sha256_hex(value) = lowercase hex SHA-256 of canonical_bytes(value)
```

### LedgerEvent

```text
payload_hash = sha256_hex(payload)

event_hash   = sha256_hex(header)
    where header = every LedgerEvent field EXCEPT event_hash and payload
```

The header contains `payload_hash` and `previous_event_hash`, so one digest covers both
the event's own content and its position in the chain. `payload` is excluded from the
header because `payload_hash` already commits to it; `event_hash` is excluded because it
is the value being computed.

### Derived identifiers

Neither identifier is random, because the coding rules forbid creating a random UUID
during deterministic replay:

```text
event_id       = "evt-" + sha256_hex({continuation_id, logical_sequence,
                                      payload_hash, previous_event_hash})[:32]

transaction_id = "txn-" + sha256_hex({continuation_id, first_logical_sequence,
                                      purpose})[:32]
```

### StateHeadManifest

```text
state_head = sha256_hex(canonical StateHeadManifest)
```

`created_at` in the manifest is **not** the wall time of manifest construction. It is
the `created_at` of the ledger event at `through_logical_sequence`. A manifest that
embedded the current clock could never be reproduced by a rebuild, which would defeat
the value's only purpose.

---

## Verification on read

`decode_canonical` parses with a strict decoder that rejects floats, duplicate object
keys, and the `NaN`/`Infinity`/`-Infinity` extensions that Python's decoder accepts by
default.

`is_canonical_text` performs a round trip: parse, re-encode, compare bytes. It returns
`False` for text carrying insignificant whitespace, non-sorted keys, non-minimal number
formatting or unnecessary escapes.

---

## Relationship to the 0.1.0 bootstrap encoding

DI-RUNTIME 0.1.0 used a marker named `DI-BOOTSTRAP-IDENTITY-0.1.0` for its
`genesis_hash`, implemented as `json.dumps(..., ensure_ascii=False, sort_keys=True,
separators=(",", ":"), allow_nan=False)`.

For the float-free material that a genesis hash covers, that encoder and this one
produce identical bytes. A migrated 0.1.0 identity root therefore still verifies
against the `genesis_hash` it was born with, and the store records which marker its root
used so that verification does not have to guess.

New genesis records use `DI-CANONICAL-JSON-1` as the marker.
