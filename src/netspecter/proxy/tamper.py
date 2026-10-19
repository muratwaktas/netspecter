"""
NetSpecter Traffic Manipulation & Interception Engine (Tamper Engine).
Implements rule-based request/response transformation, regex replacement,
header injection/stripping, and interactive manual interception queues (Burp-style).
"""

from __future__ import annotations

import asyncio
import logging
import re

from netspecter.proxy.models import (
    InterceptDecision,
    ProxyRequest,
    ProxyResponse,
    TamperAction,
    TamperPhase,
    TamperRule,
)

logger = logging.getLogger("netspecter.proxy.tamper")


class PendingInterceptItem:
    """Represents a paused flow waiting for manual approval/modification."""

    def __init__(self, request: ProxyRequest) -> None:
        self.request = request
        self.future: asyncio.Future[tuple[InterceptDecision, ProxyRequest | None]] = (
            asyncio.Future()
        )
        self.created_at = asyncio.get_event_loop().time()


class TamperEngine:
    """
    Evaluates rules and manages manual intercept queues for in-flight proxy traffic.
    """

    def __init__(self) -> None:
        self.rules: list[TamperRule] = []
        self.intercept_enabled: bool = False
        self._pending_intercepts: dict[str, PendingInterceptItem] = {}
        self._lock = asyncio.Lock()

    def add_rule(self, rule: TamperRule) -> None:
        """Appends a new declarative tampering rule."""
        self.rules.append(rule)
        logger.info("added_tamper_rule id=%s name=%s action=%s", rule.id, rule.name, rule.action)

    def remove_rule(self, rule_id: str) -> bool:
        """Removes a rule by its ID."""
        initial_len = len(self.rules)
        self.rules = [r for r in self.rules if r.id != rule_id]
        return len(self.rules) < initial_len

    def enable_manual_intercept(self, enabled: bool = True) -> None:
        """Toggles manual intercept mode (similar to Burp Interceptor)."""
        self.intercept_enabled = enabled
        logger.info("manual_intercept_mode_changed enabled=%s", enabled)

    def apply_request_rules(self, req: ProxyRequest) -> tuple[ProxyRequest, bool]:
        """
        Applies configured REQUEST-phase rules to in-flight request.
        Returns: (modified_or_original_request, should_drop_connection)
        """
        modified = False

        for rule in self.rules:
            if not rule.enabled or rule.phase != TamperPhase.REQUEST:
                continue

            # Method filter
            if rule.method and rule.method.upper() != req.method.upper():
                continue

            # URL regex filter
            if rule.url_pattern:
                try:
                    if not re.search(rule.url_pattern, req.url, re.IGNORECASE):
                        continue
                except re.error:
                    continue

            # Rule actions
            if rule.action == TamperAction.DROP:
                logger.info("tamper_rule_dropped_request rule=%s url=%s", rule.name, req.url)
                return req, True

            elif (
                rule.action == TamperAction.INJECT_HEADER and rule.header_name and rule.header_value
            ):
                req.headers[rule.header_name] = rule.header_value
                modified = True
                logger.debug(
                    "injected_request_header rule=%s header=%s", rule.name, rule.header_name
                )

            elif rule.action == TamperAction.REMOVE_HEADER and rule.header_name:
                low_name = rule.header_name.lower()
                to_remove = [k for k in req.headers if k.lower() == low_name]
                for k in to_remove:
                    del req.headers[k]
                    modified = True
                logger.debug(
                    "removed_request_header rule=%s header=%s", rule.name, rule.header_name
                )

            elif (
                rule.action == TamperAction.MODIFY_HEADER and rule.header_name and rule.header_value
            ):
                low_name = rule.header_name.lower()
                for k in list(req.headers.keys()):
                    if k.lower() == low_name:
                        req.headers[k] = rule.header_value
                        modified = True
                logger.debug(
                    "modified_request_header rule=%s header=%s", rule.name, rule.header_name
                )

            elif rule.action == TamperAction.REPLACE_BODY and rule.replace_value is not None:
                req.body = rule.replace_value.encode("utf-8")
                req.headers["Content-Length"] = str(len(req.body))
                modified = True

            elif (
                rule.action == TamperAction.REGEX_REPLACE
                and rule.search_pattern
                and rule.replace_value is not None
            ):
                text = req.text_body()
                try:
                    new_text = re.sub(rule.search_pattern, rule.replace_value, text)
                    if new_text != text:
                        req.body = new_text.encode("utf-8")
                        req.headers["Content-Length"] = str(len(req.body))
                        modified = True
                except re.error:
                    pass

        if modified:
            req.is_modified = True

        return req, False

    def apply_response_rules(self, resp: ProxyResponse) -> tuple[ProxyResponse, bool]:
        """
        Applies configured RESPONSE-phase rules to in-flight response.
        Returns: (modified_or_original_response, should_drop_connection)
        """
        modified = False

        for rule in self.rules:
            if not rule.enabled or rule.phase != TamperPhase.RESPONSE:
                continue

            if rule.action == TamperAction.DROP:
                return resp, True

            elif rule.action == TamperAction.REMOVE_HEADER and rule.header_name:
                low_name = rule.header_name.lower()
                to_remove = [k for k in resp.headers if k.lower() == low_name]
                for k in to_remove:
                    del resp.headers[k]
                    modified = True

            elif (
                rule.action == TamperAction.INJECT_HEADER and rule.header_name and rule.header_value
            ):
                resp.headers[rule.header_name] = rule.header_value
                modified = True

            elif (
                rule.action == TamperAction.MODIFY_HEADER and rule.header_name and rule.header_value
            ):
                low_name = rule.header_name.lower()
                for k in list(resp.headers.keys()):
                    if k.lower() == low_name:
                        resp.headers[k] = rule.header_value
                        modified = True

            elif (
                rule.action == TamperAction.REGEX_REPLACE
                and rule.search_pattern
                and rule.replace_value is not None
            ):
                text = resp.text_body()
                try:
                    new_text = re.sub(rule.search_pattern, rule.replace_value, text)
                    if new_text != text:
                        resp.body = new_text.encode("utf-8")
                        resp.headers["Content-Length"] = str(len(resp.body))
                        modified = True
                except re.error:
                    pass

        if modified:
            resp.is_modified = True

        return resp, False

    async def handle_manual_intercept(
        self,
        req: ProxyRequest,
        timeout: float = 60.0,
    ) -> tuple[ProxyRequest | None, bool]:
        """
        Pauses an in-flight request if manual interception is active.
        Awaits external decision via resolve_intercept().
        Returns: (forwarded_request_or_none, was_intercepted)
        """
        if not self.intercept_enabled:
            return req, False

        item = PendingInterceptItem(req)
        async with self._lock:
            self._pending_intercepts[req.id] = item

        logger.info("request_paused_in_intercept_queue id=%s url=%s", req.id, req.url)

        try:
            decision, modified_req = await asyncio.wait_for(item.future, timeout=timeout)
        except TimeoutError:
            logger.warning("intercept_timeout_auto_forwarding id=%s", req.id)
            decision = InterceptDecision.FORWARD
            modified_req = req
        finally:
            async with self._lock:
                self._pending_intercepts.pop(req.id, None)

        if decision == InterceptDecision.DROP:
            return None, True
        elif decision == InterceptDecision.EDIT_AND_FORWARD and modified_req:
            modified_req.is_modified = True
            return modified_req, True
        return req, True

    def resolve_intercept(
        self,
        request_id: str,
        decision: InterceptDecision,
        modified_req: ProxyRequest | None = None,
    ) -> bool:
        """Resolves a paused request waiting in the interceptor queue."""
        item = self._pending_intercepts.get(request_id)
        if not item or item.future.done():
            return False

        item.future.set_result((decision, modified_req))
        logger.info("resolved_intercept id=%s decision=%s", request_id, decision)
        return True

    def get_pending_intercepts(self) -> list[ProxyRequest]:
        """Returns list of currently paused requests."""
        return [item.request for item in self._pending_intercepts.values()]

    # Security Tamper Presets
    def preset_strip_security_headers(self) -> None:
        """Removes HSTS, CSP, and X-Frame-Options from all responses."""
        headers_to_strip = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "Public-Key-Pins",
        ]
        for h in headers_to_strip:
            self.add_rule(
                TamperRule(
                    name=f"Strip {h}",
                    phase=TamperPhase.RESPONSE,
                    action=TamperAction.REMOVE_HEADER,
                    header_name=h,
                )
            )

    def preset_spoof_client_ip(self, ip: str = "127.0.0.1") -> None:
        """Injects X-Forwarded-For and X-Real-IP spoof headers into all requests."""
        for header in ("X-Forwarded-For", "X-Real-IP", "X-Originating-IP", "X-Remote-IP"):
            self.add_rule(
                TamperRule(
                    name=f"Spoof {header}",
                    phase=TamperPhase.REQUEST,
                    action=TamperAction.INJECT_HEADER,
                    header_name=header,
                    header_value=ip,
                )
            )
