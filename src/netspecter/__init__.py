"""
NetSpecter: High-Performance Network & Web Security Intelligence Suite.
"""

from netspecter.cli.main import app

__version__ = "0.1.0"
__author__ = "NetSpecter Contributors"
__license__ = "MIT"

__all__ = ["__version__", "app"]


def main():
    """Package console script entry point."""
    app()
