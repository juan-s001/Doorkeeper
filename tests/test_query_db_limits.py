"""Unit tests for query_db row and byte output limits."""

from __future__ import annotations

import sqlite3
import unittest

from doorkeeper.real_tools import _format_db_rows


class TestQueryDbLimits(unittest.TestCase):
    def test_row_cap_truncates(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE items (id INTEGER, body TEXT)")
            conn.executemany("INSERT INTO items VALUES (?, ?)", [(i, "x") for i in range(15)])
            cur = conn.execute("SELECT id, body FROM items")
            out = _format_db_rows(cur, max_rows=5, max_bytes=10_000)
            self.assertIn("truncated at 5 rows", out)
            # header + 5 rows + truncation notice
            self.assertEqual(len(out.splitlines()), 7)
        finally:
            conn.close()

    def test_byte_cap_truncates(self) -> None:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE items (id INTEGER, body TEXT)")
            conn.executemany("INSERT INTO items VALUES (?, ?)", [(i, "a" * 50) for i in range(10)])
            cur = conn.execute("SELECT id, body FROM items")
            out = _format_db_rows(cur, max_rows=100, max_bytes=160)
            self.assertIn("truncated", out)
            self.assertLess(len(out.encode("utf-8")), 300)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
