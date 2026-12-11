"""Global pytest configuration for deterministic cross-platform CLI & CI test execution."""

from __future__ import annotations

import os


def _disable_ansi_for_tests() -> None:
    os.environ["NO_COLOR"] = "1"
    os.environ["TERM"] = "dumb"
    for var in ("FORCE_COLOR", "CLICOLOR_FORCE", "PY_COLORS"):
        os.environ.pop(var, None)


_disable_ansi_for_tests()


def pytest_configure(config) -> None:  # type: ignore[no-untyped-def]
    """Ensure Rich/Typer CLI output stays free of ANSI escape sequences in CI runners."""
    _disable_ansi_for_tests()
