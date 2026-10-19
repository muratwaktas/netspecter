"""
NetSpecter Semantic Version and Version Expression Matching Engine.
Supports semantic versioning (SemVer), OpenSSH style revisions (e.g. 8.5p1),
Tomcat/Apache build numbers, and range expressions (>=, <=, >, <, ==, !=, comma ranges).
"""

from __future__ import annotations

import re
from typing import Any


class VersionMatcher:
    """
    Evaluates whether a software version string satisfies a vulnerability constraint expression.

    Supported expression formats:
      - ">=8.5p1, <9.8p1" (comma or space separated interval)
      - "<2.4.50"
      - "<=1.18.0"
      - "==8.1.0"
      - "!=1.2.3"
      - "2.4.0 - 2.4.49" (hyphenated range)
      - "*" or "any" (matches all versions)
    """

    # Matches individual comparison clauses like "<= 2.4.49" or ">=8.5p1"
    CLAUSE_PATTERN = re.compile(r"^\s*(>=|<=|>|<|==|!=|=)?\s*([a-zA-Z0-9_\.\-]+)\s*$")

    @classmethod
    def parse_version_tuple(cls, ver_str: str) -> tuple[Any, ...]:
        """
        Deconstructs a version string into a comparable tuple of integers and strings.
        Examples:
          "2.4.41"        -> (2, 4, 41)
          "8.5p1"         -> (8, 5, "p", 1)
          "1.18.0-dev"    -> (1, 18, 0, "dev")
          "v1.0.0"        -> (1, 0, 0)
        """
        if not ver_str:
            return (0,)

        # Strip leading 'v' or 'v.'
        s = ver_str.strip().lstrip("vV")

        # Split on common delimiters (. and - and _)
        # Also split digits and letters: e.g. "8p1" -> [8, "p", 1]
        tokens = re.findall(r"\d+|[a-zA-Z]+", s)
        result: list[Any] = []
        for token in tokens:
            if token.isdigit():
                result.append(int(token))
            else:
                result.append(token.lower())

        return tuple(result) if result else (0,)

    @classmethod
    def compare_versions(cls, ver_a: str, ver_b: str) -> int:
        """
        Compares two version strings.
        Returns:
          -1 if ver_a < ver_b
           0 if ver_a == ver_b
           1 if ver_a > ver_b
        """
        tuple_a = cls.parse_version_tuple(ver_a)
        tuple_b = cls.parse_version_tuple(ver_b)

        # Pad shorter tuple with zeros if comparing pure number sequences
        len_a = len(tuple_a)
        len_b = len(tuple_b)
        max_len = max(len_a, len_b)

        for i in range(max_len):
            part_a = tuple_a[i] if i < len_a else 0
            part_b = tuple_b[i] if i < len_b else 0

            # If both are integers
            if isinstance(part_a, int) and isinstance(part_b, int):
                if part_a < part_b:
                    return -1
                if part_a > part_b:
                    return 1
            # If one is int and other is str
            elif isinstance(part_a, int) and isinstance(part_b, str):
                # Integer release is generally considered higher than pre-release string (e.g. 1.0 vs 1.0rc1)
                # except for OpenSSH 'p' (patch) which behaves like a modifier
                if part_b.startswith("p") and i > 0 and isinstance(tuple_b[i - 1], int):
                    # For OpenSSH e.g. "8.5" vs "8.5p1": 8.5p1 is > 8.5
                    return -1
                return 1
            elif isinstance(part_a, str) and isinstance(part_b, int):
                if part_a.startswith("p") and i > 0 and isinstance(tuple_a[i - 1], int):
                    return 1
                return -1
            else:
                # Both are strings
                str_a = str(part_a)
                str_b = str(part_b)
                if str_a < str_b:
                    return -1
                if str_a > str_b:
                    return 1

        return 0

    @classmethod
    def _evaluate_single_op(cls, target_version: str, op: str, constraint_version: str) -> bool:
        """Evaluates a single binary operator condition."""
        cmp = cls.compare_versions(target_version, constraint_version)
        if op in ("<",):
            return cmp < 0
        if op in ("<=",):
            return cmp <= 0
        if op in (">",):
            return cmp > 0
        if op in (">=",):
            return cmp >= 0
        if op in ("==", "=", ""):
            # If constraint has fewer parts (e.g. "2.4"), check if target starts with it
            t_tup = cls.parse_version_tuple(target_version)
            c_tup = cls.parse_version_tuple(constraint_version)
            if len(c_tup) < len(t_tup) and all(isinstance(x, int) for x in c_tup):
                return t_tup[: len(c_tup)] == c_tup
            return cmp == 0
        if op in ("!=",):
            return cmp != 0
        return False

    @classmethod
    def matches(cls, target_version: str | None, expression: str | None) -> bool:
        """
        Returns True if `target_version` matches the constraint `expression`.

        Examples:
          matches("1.18.0", "<=1.18.0") -> True
          matches("8.5p1", ">=8.5p1, <9.8p1") -> True
          matches("9.8p1", ">=8.5p1, <9.8p1") -> False
          matches("2.4.49", "2.4.0 - 2.4.49") -> True
        """
        if not target_version or not expression:
            return False

        expr = expression.strip()
        if expr in ("*", "any", "ALL", ""):
            return True

        # Handle hyphenated range: "2.4.0 - 2.4.49"
        if " - " in expr:
            parts = expr.split(" - ", 1)
            low, high = parts[0].strip(), parts[1].strip()
            return (
                cls.compare_versions(target_version, low) >= 0
                and cls.compare_versions(target_version, high) <= 0
            )

        # Handle multiple conditions separated by comma, semicolon, or '&&'
        clauses = re.split(r"[,;]+|&&", expr)
        for raw_clause in clauses:
            clause = raw_clause.strip()
            if not clause:
                continue

            m = cls.CLAUSE_PATTERN.match(clause)
            if not m:
                # Could not parse clause, fallback to exact string check
                if clause == target_version:
                    continue
                return False

            op = m.group(1) or "=="
            constraint_ver = m.group(2)

            if not cls._evaluate_single_op(target_version, op, constraint_ver):
                return False

        return True
