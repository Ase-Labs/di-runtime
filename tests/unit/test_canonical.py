"""DI-CANONICAL-JSON-1 contract tests.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

These cover the master plan's canonicality requirements directly: the same logical
value must hash the same way, whitespace and key order must not be able to change a
hash, and a value the contract does not define must fail loudly rather than being
coerced.
"""

from __future__ import annotations

import json
import unittest

from di_runtime.canonical import (
    CanonicalizationError,
    canonical_bytes,
    canonical_text,
    decode_canonical,
    is_canonical_text,
    sha256_hex,
)


class CanonicalEncodingTests(unittest.TestCase):
    def test_object_keys_are_sorted_by_code_point(self) -> None:
        self.assertEqual(canonical_text({"b": 1, "a": 2, "A": 3}), '{"A":3,"a":2,"b":1}')

    def test_no_insignificant_whitespace(self) -> None:
        self.assertEqual(canonical_text({"a": [1, 2], "b": {}}), '{"a":[1,2],"b":{}}')

    def test_key_order_cannot_alter_the_hash(self) -> None:
        first = {"alpha": 1, "beta": {"x": True, "y": None}}
        second = {"beta": {"y": None, "x": True}, "alpha": 1}
        self.assertEqual(sha256_hex(first), sha256_hex(second))

    def test_same_logical_value_hashes_identically(self) -> None:
        value = {"list": [1, "two", None, False], "nested": {"deep": {"deeper": 3}}}
        self.assertEqual(sha256_hex(value), sha256_hex(json.loads(json.dumps(value))))

    def test_non_ascii_is_emitted_literally_as_utf8(self) -> None:
        self.assertEqual(canonical_bytes({"k": "grün"}), '{"k":"grün"}'.encode("utf-8"))

    def test_control_characters_use_the_short_escape_where_one_exists(self) -> None:
        self.assertEqual(canonical_text("a\nb\tc"), '"a\\nb\\tc"')

    def test_other_control_characters_use_lowercase_hex(self) -> None:
        self.assertEqual(canonical_text("\x01"), '"\\u0001"')

    def test_solidus_is_not_escaped(self) -> None:
        self.assertEqual(canonical_text("a/b"), '"a/b"')

    def test_booleans_are_not_confused_with_integers(self) -> None:
        self.assertEqual(canonical_text({"a": True, "b": 1}), '{"a":true,"b":1}')
        self.assertNotEqual(sha256_hex(True), sha256_hex(1))

    def test_empty_containers(self) -> None:
        self.assertEqual(canonical_text({"a": {}, "b": []}), '{"a":{},"b":[]}')


class CanonicalRejectionTests(unittest.TestCase):
    """Unsupported non-canonical values must fail explicitly."""

    def test_float_is_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError) as ctx:
            canonical_text({"seconds": 1.5})
        self.assertIn("float", str(ctx.exception))

    def test_nan_and_infinity_are_rejected(self) -> None:
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(CanonicalizationError):
                canonical_text({"v": value})

    def test_non_string_keys_are_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonical_text({1: "one"})

    def test_bytes_tuple_and_set_are_rejected(self) -> None:
        for value in (b"bytes", (1, 2), {1, 2}):
            with self.assertRaises(CanonicalizationError):
                canonical_text({"v": value})

    def test_integers_outside_int64_are_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonical_text({"v": 2**63})
        with self.assertRaises(CanonicalizationError):
            canonical_text({"v": -(2**63) - 1})

    def test_int64_boundaries_are_accepted(self) -> None:
        self.assertEqual(canonical_text(2**63 - 1), "9223372036854775807")
        self.assertEqual(canonical_text(-(2**63)), "-9223372036854775808")

    def test_error_names_the_path_of_the_offending_value(self) -> None:
        with self.assertRaises(CanonicalizationError) as ctx:
            canonical_text({"outer": {"inner": [0, 1.25]}})
        self.assertIn("outer.inner[1]", str(ctx.exception))

    def test_unpaired_surrogate_is_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonical_text("\ud800")

    def test_excessive_nesting_is_rejected(self) -> None:
        value: object = "leaf"
        for _ in range(300):
            value = [value]
        with self.assertRaises(CanonicalizationError):
            canonical_text(value)


class CanonicalDecodingTests(unittest.TestCase):
    def test_round_trip_of_canonical_text(self) -> None:
        text = canonical_text({"b": [1, 2], "a": "x"})
        self.assertTrue(is_canonical_text(text))
        self.assertEqual(canonical_text(decode_canonical(text)), text)

    def test_whitespace_makes_text_non_canonical(self) -> None:
        self.assertFalse(is_canonical_text('{"a": 1}'))

    def test_wrong_key_order_makes_text_non_canonical(self) -> None:
        self.assertFalse(is_canonical_text('{"b":1,"a":2}'))

    def test_duplicate_keys_are_rejected_on_read(self) -> None:
        with self.assertRaises(CanonicalizationError):
            decode_canonical('{"a":1,"a":2}')

    def test_floats_are_rejected_on_read(self) -> None:
        with self.assertRaises(CanonicalizationError):
            decode_canonical('{"a":1.5}')

    def test_json_nan_extension_is_rejected_on_read(self) -> None:
        with self.assertRaises(CanonicalizationError):
            decode_canonical('{"a":NaN}')

    def test_byte_order_mark_is_rejected(self) -> None:
        with self.assertRaises(CanonicalizationError):
            decode_canonical("﻿{}")


if __name__ == "__main__":
    unittest.main()
