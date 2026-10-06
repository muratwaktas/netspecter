"""
NetSpecter Shannon Entropy & Secret Sanitization Engine.
Computes mathematical information entropy to discern true cryptographic secrets
from structured identifiers, hashes, and dummy placeholders.
"""

from __future__ import annotations

import collections
import math
import re


def calculate_shannon_entropy(data: str) -> float:
    """
    Calculate the base-2 Shannon entropy of a given string.

    Entropy measures the uncertainty or unpredictability of information content.
    Truly random Base64 or Hexadecimal tokens typically exhibit an entropy > 3.5 - 4.5.

    Returns:
        float: Entropy value in bits per character (0.0 to ~8.0).
    """
    if not data:
        return 0.0

    length = len(data)
    counts = collections.Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def is_high_entropy(data: str, threshold: float = 3.5) -> bool:
    """Check whether a string exceeds the minimum information entropy threshold."""
    return calculate_shannon_entropy(data) >= threshold


def mask_secret(secret: str, prefix_visible: int = 4, suffix_visible: int = 4) -> str:
    """
    Safely mask a sensitive secret token for reporting evidence.

    Retains the first and last few characters for auditing identification while
    replacing all middle characters with asterisks.
    """
    clean = secret.strip()
    length = len(clean)

    if length <= 8:
        return "*" * length

    if length <= prefix_visible + suffix_visible:
        return clean[:2] + ("*" * (length - 4)) + clean[-2:]

    prefix = clean[:prefix_visible]
    suffix = clean[-suffix_visible:]
    masked_middle = "*" * (length - (prefix_visible + suffix_visible))

    return f"{prefix}{masked_middle}{suffix}"


def luhn_checksum(candidate: str) -> bool:
    """
    Validate credit card candidate numbers against the Luhn algorithm (Mod 10).
    Eliminates false positives on arbitrary sequences of digits.
    """
    digits_only = re.sub(r"\D", "", candidate)
    if not (13 <= len(digits_only) <= 19):
        return False

    digits = [int(d) for d in digits_only]
    checksum = 0
    reverse_digits = digits[::-1]

    for idx, d in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = d * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += d

    return checksum % 10 == 0
