"""HTML Attack Surface Parser.

Non-blocking, event-driven streaming parser extracting links, scripts,
forms, input parameters, and inline JavaScript API routes.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

from netspecter.core.models import DiscoveredForm, FormInput

# Sensitive parameter / input heuristics
SENSITIVE_FIELD_REGEX = re.compile(
    r"(?i)(password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?token|auth|card|cvv|credit|ssn|pin)"
)
CSRF_FIELD_REGEX = re.compile(
    r"(?i)(csrf|xsrf|_token|authenticity[_-]?token|__requestverificationtoken|anti[_-]?forgery|nonce)"
)
API_ROUTE_REGEX = re.compile(
    r"""['"](/(?:api|v[0-9]+|rest|graphql|admin|auth|oauth|users?|account)/[a-zA-Z0-9_\-\./]+)['"]"""
)


class HTMLAttackSurfaceParser(HTMLParser):
    """Parses HTML DOM to uncover attack surface elements and security misconfigurations."""

    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url
        self.title: str | None = None
        self._in_title = False
        self._title_buffer: list[str] = []

        # Discovered items
        self.links: set[str] = set()
        self.script_srcs: set[str] = set()
        self.api_routes: set[str] = set()
        self.forms: list[DiscoveredForm] = []

        # Current form parsing state
        self._current_form: dict[str, Any] | None = None
        self._in_script = False
        self._script_buffer: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Handle opening tags."""
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        if tag == "title":
            self._in_title = True
            self._title_buffer = []

        elif tag == "script":
            self._in_script = True
            self._script_buffer = []
            src = attr_dict.get("src")
            if src:
                resolved = self._normalize_url(src)
                if resolved:
                    self.script_srcs.add(resolved)

        elif tag in ("a", "area"):
            href = attr_dict.get("href")
            if href and not href.startswith(("javascript:", "mailto:", "tel:", "#")):
                resolved = self._normalize_url(href)
                if resolved:
                    self.links.add(resolved)

        elif tag == "link":
            href = attr_dict.get("href")
            rel = attr_dict.get("rel", "").lower()
            if href and rel in ("stylesheet", "icon", "preload", "alternate"):
                resolved = self._normalize_url(href)
                if resolved:
                    self.links.add(resolved)

        elif tag == "form":
            action = attr_dict.get("action", "")
            action_url = self._normalize_url(action) if action else self.base_url
            method = attr_dict.get("method", "GET").upper()
            enctype = attr_dict.get("enctype", "application/x-www-form-urlencoded")

            self._current_form = {
                "page_url": self.base_url,
                "action_url": action_url or self.base_url,
                "method": method,
                "enctype": enctype,
                "inputs": [],
                "has_csrf_token": False,
                "csrf_token_field": None,
                "has_password_field": False,
                "issues": [],
            }

        elif tag in ("input", "textarea", "select", "button") and self._current_form is not None:
            name = attr_dict.get("name", "")
            input_type = attr_dict.get("type", "text" if tag == "input" else tag).lower()
            value = attr_dict.get("value")

            is_sensitive = bool(SENSITIVE_FIELD_REGEX.search(name) or input_type == "password")
            if input_type == "password":
                self._current_form["has_password_field"] = True

            # CSRF token heuristic check
            if CSRF_FIELD_REGEX.search(name) or (value and CSRF_FIELD_REGEX.search(value)):
                self._current_form["has_csrf_token"] = True
                self._current_form["csrf_token_field"] = name

            self._current_form["inputs"].append(
                FormInput(
                    name=name,
                    input_type=input_type,
                    value=value if input_type != "password" else None,
                    is_sensitive=is_sensitive,
                )
            )

    def handle_endtag(self, tag: str) -> None:
        """Handle closing tags."""
        if tag == "title":
            self._in_title = False
            self.title = "".join(self._title_buffer).strip()

        elif tag == "script":
            self._in_script = False
            script_content = "".join(self._script_buffer)
            # Scan script text for internal API routes
            for match in API_ROUTE_REGEX.findall(script_content):
                resolved = self._normalize_url(match)
                if resolved:
                    self.api_routes.add(resolved)

        elif tag == "form" and self._current_form is not None:
            form_dict = self._current_form
            self._current_form = None

            # Security heuristics on the completed form
            issues: list[str] = []
            is_insecure = False

            # Check 1: Sensitive data via GET method (CWE-598)
            if form_dict["method"] == "GET" and form_dict["has_password_field"]:
                issues.append(
                    "Form transmits password via HTTP GET query string, exposing credentials in browser history and server logs (CWE-598)."
                )
                is_insecure = True

            # Check 2: State-changing POST form missing CSRF protection (CWE-352)
            if form_dict["method"] in ("POST", "PUT", "DELETE") and not form_dict["has_csrf_token"]:
                issues.append(
                    "State-changing form lacks recognized Anti-CSRF token verification field (CWE-352)."
                )

            # Check 3: Form submission to plain HTTP from HTTPS
            if self.base_url.startswith("https://") and form_dict["action_url"].startswith(
                "http://"
            ):
                issues.append(
                    "Insecure submission: Form on HTTPS action points to unencrypted HTTP endpoint (CWE-319)."
                )
                is_insecure = True

            form_obj = DiscoveredForm(
                page_url=form_dict["page_url"],
                action_url=form_dict["action_url"],
                method=form_dict["method"],
                enctype=form_dict["enctype"],
                has_csrf_token=form_dict["has_csrf_token"],
                csrf_token_field=form_dict["csrf_token_field"],
                inputs=form_dict["inputs"],
                has_password_field=form_dict["has_password_field"],
                is_insecure_transmission=is_insecure,
                issues=issues,
            )
            self.forms.append(form_obj)

    def handle_data(self, data: str) -> None:
        """Handle raw text between tags."""
        if self._in_title:
            self._title_buffer.append(data)
        elif self._in_script:
            self._script_buffer.append(data)

    def _normalize_url(self, raw_url: str) -> str | None:
        """Resolve relative URL to absolute URL, stripping fragment."""
        try:
            joined = urljoin(self.base_url, raw_url.strip())
            parsed = urlparse(joined)
            if parsed.scheme not in ("http", "https"):
                return None
            # Return URL without fragment (#...)
            return parsed._replace(fragment="").geturl()
        except Exception:
            return None


def extract_url_parameters(url: str) -> tuple[list[str], list[str]]:
    """Extract query parameters and identify sensitive parameter keys.

    Returns:
        tuple[list[all_params], list[sensitive_params]]
    """
    try:
        parsed = urlparse(url)
        params = list(parse_qs(parsed.query).keys())
        sensitive = [p for p in params if SENSITIVE_FIELD_REGEX.search(p)]
        return params, sensitive
    except Exception:
        return [], []
