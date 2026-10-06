"""
NetSpecter Vulnerability Signatures & Non-Destructive Payload Matrix.
Provides regex error patterns for SQLi, XSS canary reflection rules,
LFI path traversal patterns, and open redirection heuristics.
"""

from __future__ import annotations

import re

# Comprehensive SQL Database Error Regex Patterns
SQL_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "MySQL / MariaDB": [
        re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
        re.compile(r"warning:\s+mysql[a-z_]*\(", re.IGNORECASE),
        re.compile(r"valid mysql result", re.IGNORECASE),
        re.compile(r"mySQL client library", re.IGNORECASE),
        re.compile(r"com\.mysql\.jdbc\.exceptions", re.IGNORECASE),
    ],
    "PostgreSQL": [
        re.compile(r"PostgreSQL.*ERROR", re.IGNORECASE),
        re.compile(r"warning:\s+pg_[a-z_]*\(", re.IGNORECASE),
        re.compile(r"valid PostgreSQL result", re.IGNORECASE),
        re.compile(r"Npgsql\.", re.IGNORECASE),
        re.compile(r"org\.postgresql\.util\.PSQLException", re.IGNORECASE),
    ],
    "Microsoft SQL Server": [
        re.compile(r"driver.*sql[\-\_\ ]*server", re.IGNORECASE),
        re.compile(r"OLE DB.*SQL Server", re.IGNORECASE),
        re.compile(r"unclosed quotation mark (after|before) the character string", re.IGNORECASE),
        re.compile(r"System\.Data\.SqlClient\.SqlException", re.IGNORECASE),
    ],
    "SQLite": [
        re.compile(r"SQLite/JDBCDriver", re.IGNORECASE),
        re.compile(r"sqlite3\.OperationalError", re.IGNORECASE),
        re.compile(r"System\.Data\.SQLite\.SQLiteException", re.IGNORECASE),
        re.compile(r"near \".*\": syntax error", re.IGNORECASE),
    ],
    "Oracle": [
        re.compile(r"\bORA-[0-9]{4,5}", re.IGNORECASE),
        re.compile(r"Oracle error", re.IGNORECASE),
        re.compile(r"oracle\.jdbc\.driver", re.IGNORECASE),
    ],
}

# Safe SQL injection probe characters
SQLI_PAYLOADS: list[str] = [
    "'",
    '"',
    "\\",
    "'))",
    "' OR '1'='1",
    "1' ORDER BY 1--",
]

# Reflected XSS Canary Tokens & Verification Matchers
XSS_CANARY_PAYLOADS: list[tuple[str, re.Pattern]] = [
    (
        "nspec<xss77>",
        re.compile(r"nspec<xss77>", re.IGNORECASE),
    ),
    (
        'nspec"xss77>',
        re.compile(r'nspec"xss77>', re.IGNORECASE),
    ),
    (
        "nspec'xss77>",
        re.compile(r"nspec'xss77>", re.IGNORECASE),
    ),
]

# Path Traversal (LFI) Payloads & Target Signatures
LFI_PAYLOADS: list[str] = [
    "../../../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "../../../../../../../../windows/win.ini",
    r"..\..\..\..\..\..\..\..\windows\win.ini",
]

LFI_ERROR_PATTERNS: list[re.Pattern] = [
    re.compile(r"root:.*:0:0:", re.IGNORECASE),
    re.compile(r"daemon:.*:1:1:", re.IGNORECASE),
    re.compile(r"\[extensions\]", re.IGNORECASE),
    re.compile(r"\[fonts\]", re.IGNORECASE),
    re.compile(r"; for 16-bit app support", re.IGNORECASE),
]

# Open Redirect Payloads & Target Test Domains
OPEN_REDIRECT_PAYLOADS: list[str] = [
    "https://example.com/",
    "//example.com/",
    r"/\example.com/",
]

# Candidate parameter names frequently associated with sensitive features
SENSITIVE_PARAMETER_KEYWORDS = {
    "redirect": ["redirect", "url", "next", "return", "return_to", "dest", "target", "goto", "out"],
    "lfi": ["file", "path", "page", "include", "doc", "view", "template", "load", "content"],
    "ssrf": ["fetch", "uri", "feed", "webhook", "proxy", "host", "endpoint", "api_url"],
}
