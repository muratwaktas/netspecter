# Contributing to NetSpecter

Thank you for your interest in contributing to **NetSpecter**! We welcome bug fixes, documentation improvements, new defensive audit checks, and performance enhancements.

## Code of Conduct & Ethical Guidelines

- All contributions must adhere strictly to defensive, authorized security auditing practices.
- PRs containing destructive exploits, weaponized payloads, or malicious automation will be rejected immediately.

## Development Setup

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/your-username/netspecter.git
   cd netspecter
   ```

2. Install dependencies with `uv`:
   ```bash
   uv sync
   ```

3. Run the test suite:
   ```bash
   uv run pytest
   ```

4. Format and lint your code:
   ```bash
   uv run ruff check .
   uv run ruff format .
   ```

## Pull Request Guidelines

- Ensure every new feature or check is covered by unit tests in `tests/`.
- Maintain strict type hints (`mypy` / `pyright` compliant).
- Use descriptive commit messages following the Conventional Commits specification.
