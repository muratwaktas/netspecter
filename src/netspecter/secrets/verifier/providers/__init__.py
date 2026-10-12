"""
NetSpecter Secret Verifiers Provider Registry.
Aggregates and exposes active live credential verifiers.
"""

from __future__ import annotations

from netspecter.secrets.verifier.providers.ai_providers import (
    AnthropicVerifier,
    HuggingFaceVerifier,
    OpenAIVerifier,
)
from netspecter.secrets.verifier.providers.aws import AWSSecretVerifier
from netspecter.secrets.verifier.providers.database import DatabaseURISecretVerifier
from netspecter.secrets.verifier.providers.github import GitHubSecretVerifier
from netspecter.secrets.verifier.providers.gitlab import GitLabSecretVerifier
from netspecter.secrets.verifier.providers.slack import SlackSecretVerifier
from netspecter.secrets.verifier.providers.stripe import StripeSecretVerifier

__all__ = [
    "AWSSecretVerifier",
    "AnthropicVerifier",
    "DatabaseURISecretVerifier",
    "GitHubSecretVerifier",
    "GitLabSecretVerifier",
    "HuggingFaceVerifier",
    "OpenAIVerifier",
    "SlackSecretVerifier",
    "StripeSecretVerifier",
]
