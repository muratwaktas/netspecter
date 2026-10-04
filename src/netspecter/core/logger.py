"""
NetSpecter Structured Logging.
Sets up colored, styled terminal logging utilizing RichHandler.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

console = Console()


def get_logger(name: str = "netspecter", verbose: bool = False) -> logging.Logger:
    """Configures and retrieves a logger instance styled with Rich."""
    logger = logging.getLogger(name)

    if not logger.handlers:
        level = logging.DEBUG if verbose else logging.INFO
        logger.setLevel(level)

        handler = RichHandler(
            console=console,
            show_time=True,
            show_path=False,
            rich_tracebacks=True,
            markup=True,
        )
        handler.setLevel(level)
        logger.addHandler(handler)
    else:
        level = logging.DEBUG if verbose else logging.INFO
        logger.setLevel(level)
        for h in logger.handlers:
            h.setLevel(level)

    return logger
