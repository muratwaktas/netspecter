"""
NetSpecter Secret Signatures & Validation Matrix.
Contains high-precision regular expressions, entropy criteria, and algorithmic checksums
for detecting leaked cloud tokens, private keys, database credentials, SaaS tokens, and PII.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from netspecter.core.models import RiskSeverity
from netspecter.secrets.entropy import luhn_checksum
from netspecter.secrets.models import SecretCategory

DUMMY_SECRET_BLOCKLIST = frozenset(
    {
        "akiaiosfodnn7example",
        "wjalrxruztnfemi/k7mdeng/bpxrfiencyexamplekey",
        "sk_live_000000000000000000000000",
        "your_api_key_here",
        "insert_token_here",
        "xxxxxxxxxxxxxxxxxxxx",
        "12345678901234567890",
    }
)


@dataclass(frozen=True)
class SecretRule:
    """Individual rule definition for matching and validating a sensitive secret pattern."""

    name: str
    category: SecretCategory
    severity: RiskSeverity
    pattern: re.Pattern[str]
    description: str
    remediation: str
    min_entropy: float | None = None
    custom_validator: Callable[[str], bool] | None = None
    cwe_id: str = "CWE-798"


SECRET_RULES: list[SecretRule] = [
    # =========================================================================
    # 1. CLOUD PROVIDER CREDENTIALS
    # =========================================================================
    SecretRule(
        name="AWS Access Key ID",
        category=SecretCategory.CLOUD_PROVIDER,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(
            r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"
        ),
        description="Active AWS Access Key ID exposed in client-accessible resources. Grants programmatic AWS IAM API access.",
        remediation="Revoke the exposed key immediately via AWS IAM, audit CloudTrail logs for unauthorized usage, and store secrets in AWS Secrets Manager.",
    ),
    SecretRule(
        name="AWS Secret Access Key",
        category=SecretCategory.CLOUD_PROVIDER,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(
            r"(?i)\baws[_\s]?secret[_\s]?(?:access)?[_\s]?(?:key)?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        description="AWS Secret Access Key paired with IAM credentials exposed in code or config strings.",
        remediation="Rotate AWS credentials immediately and ensure no IAM credentials are hardcoded into public repositories.",
        min_entropy=3.8,
    ),
    SecretRule(
        name="Google Cloud / Firebase API Key",
        category=SecretCategory.CLOUD_PROVIDER,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        description="Google Cloud Platform or Firebase API Key identified. Unrestricted keys can lead to cloud resource abuse and unauthorized quota exhaustion.",
        remediation="Restrict key usage by HTTP referrer and specific GCP API services in Google Cloud Console Credentials.",
    ),
    SecretRule(
        name="Azure Storage Key / Shared Access Signature",
        category=SecretCategory.CLOUD_PROVIDER,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"(?i)\b(?:sig|AccountKey)=([a-zA-Z0-9%+/=]{43,88})\b"),
        description="Azure Storage Account Key or Shared Access Signature (SAS) token exposed.",
        remediation="Regenerate Azure storage account keys or revoke the SAS token policy in Azure Storage Explorer.",
    ),
    # =========================================================================
    # 2. VCS & DEVELOPER TOKENS
    # =========================================================================
    SecretRule(
        name="GitHub Personal Access Token (Classic)",
        category=SecretCategory.VCS_TOKEN,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"\bghp_[0-9a-zA-Z]{36}\b"),
        description="GitHub classic Personal Access Token exposed. Can grant read/write access to private code repositories and packages.",
        remediation="Revoke the token immediately in GitHub Account Settings > Developer settings > Personal access tokens.",
    ),
    SecretRule(
        name="GitHub Fine-Grained Personal Access Token",
        category=SecretCategory.VCS_TOKEN,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"\bgithub_pat_[0-9a-zA-Z_]{82}\b"),
        description="GitHub fine-grained access token discovered in asset.",
        remediation="Revoke the fine-grained token in GitHub settings.",
    ),
    SecretRule(
        name="GitLab Personal Access Token",
        category=SecretCategory.VCS_TOKEN,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"\bglpat-[0-9a-zA-Z\-_]{20,}\b"),
        description="GitLab Personal Access Token discovered in response.",
        remediation="Revoke the exposed token in GitLab User Settings > Access Tokens.",
    ),
    SecretRule(
        name="NPM Access Token",
        category=SecretCategory.VCS_TOKEN,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"\bnpm_[0-9a-zA-Z]{36}\b"),
        description="NPM registry publication token exposed. Can enable software supply chain hijacking via malicious package releases.",
        remediation="Revoke the NPM token immediately via `npm token revoke`.",
    ),
    SecretRule(
        name="PyPI API Token",
        category=SecretCategory.VCS_TOKEN,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z\-_]{50,}\b"),
        description="Python Package Index (PyPI) deployment token exposed.",
        remediation="Revoke the token in PyPI account settings under Manage Tokens.",
    ),
    # =========================================================================
    # 3. PAYMENT & SAAS CREDENTIALS
    # =========================================================================
    SecretRule(
        name="Stripe Live Secret Key",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        description="Live Stripe Secret API Key exposed. Allows full administrative control over transactions, customer bank accounts, and refunds.",
        remediation="Immediately roll the key in the Stripe Dashboard > Developers > API keys.",
    ),
    SecretRule(
        name="Stripe Live Restricted Key",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b"),
        description="Live Stripe Restricted Key exposed in client assets.",
        remediation="Roll the restricted key in the Stripe Dashboard.",
    ),
    SecretRule(
        name="Slack Incoming Webhook",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(
            r"https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9a-zA-Z]{24}"
        ),
        description="Exposed Slack Webhook allows unauthorized entities to inject messages into internal corporate communication channels.",
        remediation="Delete and recreate the webhook in the Slack Apps console.",
    ),
    SecretRule(
        name="Slack Bot Token",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bxoxb-[0-9]{11,}-[0-9]{11,}-[0-9a-zA-Z]{24}\b"),
        description="Slack Bot OAuth Token exposed in public frontend assets.",
        remediation="Revoke the token in the Slack API dashboard.",
    ),
    SecretRule(
        name="Discord Webhook URL",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.MEDIUM,
        pattern=re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,21}/[A-Za-z0-9_-]{60,68}"
        ),
        description="Discord webhook URL exposed, allowing arbitrary server notification injection.",
        remediation="Delete the webhook in Discord Server Settings > Integrations.",
    ),
    SecretRule(
        name="OpenAI API Key",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bsk-(?:proj-)?[0-9a-zA-Z_-]{32,}\b"),
        description="OpenAI API Key exposed. May allow unauthorized billable model inference requests.",
        remediation="Revoke the key in OpenAI Dashboard > API Keys.",
    ),
    SecretRule(
        name="Telegram Bot Token",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\b[0-9]{9,10}:[0-9A-Za-z_-]{35}\b"),
        description="Telegram Bot API Token discovered.",
        remediation="Revoke the token using @BotFather on Telegram.",
    ),
    SecretRule(
        name="Twilio Account SID",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bAC[a-f0-9]{32}\b"),
        description="Twilio Account SID identifier found.",
        remediation="Review Twilio console access controls and ensure corresponding Auth Tokens are secured.",
    ),
    SecretRule(
        name="Hugging Face User Access Token",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bhf_[a-zA-Z0-9]{34,}\b"),
        description="Hugging Face API Access Token exposed. Can grant access to private models, datasets, and inference endpoints.",
        remediation="Revoke the token in Hugging Face Account Settings > Access Tokens.",
    ),
    SecretRule(
        name="SendGrid API Key",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bSG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}\b"),
        description="SendGrid Email API Key exposed. May allow unauthorized transactional email sending, spoofing, and spam propagation.",
        remediation="Revoke the API key in the SendGrid Dashboard under Settings > API Keys.",
    ),
    SecretRule(
        name="Mailgun API Key",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"),
        description="Mailgun API Private Key discovered. Can permit unauthorized domain email dispatch and account management.",
        remediation="Roll the primary and secondary API keys in the Mailgun Control Panel.",
    ),
    SecretRule(
        name="Postman API Key",
        category=SecretCategory.PAYMENT_SAAS,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(r"\bPMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34}\b"),
        description="Postman API Key exposed. Enables read/write access to internal workspace collections and environment variables.",
        remediation="Delete and regenerate the API key in Postman Account Settings > API Keys.",
    ),
    # =========================================================================
    # 4. CRYPTOGRAPHIC PRIVATE KEYS
    # =========================================================================
    SecretRule(
        name="RSA / EC / OpenSSH Private Key",
        category=SecretCategory.PRIVATE_KEY,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        ),
        description="Asymmetric cryptographic private key exposed in plaintext. Enables server impersonation, TLS MITM, and SSH server compromise.",
        remediation="Immediately revoke and regenerate keypairs on affected hosts and rotate corresponding public keys.",
        cwe_id="CWE-321",
    ),
    SecretRule(
        name="PGP Private Key Block",
        category=SecretCategory.PRIVATE_KEY,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(
            r"-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----"
        ),
        description="Pretty Good Privacy (PGP) private key block exposed.",
        remediation="Revoke PGP key on public keyservers.",
        cwe_id="CWE-321",
    ),
    # =========================================================================
    # 5. DATABASE CONNECTION STRINGS
    # =========================================================================
    SecretRule(
        name="Database Connection String with Credentials",
        category=SecretCategory.DATABASE_URI,
        severity=RiskSeverity.CRITICAL,
        pattern=re.compile(
            r"\b(?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp)://[^:\s'\"`]+:[^@\s'\"`]+@[^\s/'\"`]+"
        ),
        description="Database connection URI containing hardcoded username and password in plaintext.",
        remediation="Remove database credentials from source assets. Utilize cloud identity-based authentication (e.g. AWS IAM Database Auth, GCP Cloud SQL Auth Proxy).",
        cwe_id="CWE-256",
    ),
    # =========================================================================
    # 6. AUTHENTICATION TOKENS (JWT)
    # =========================================================================
    SecretRule(
        name="JSON Web Token (JWT)",
        category=SecretCategory.AUTH_TOKEN,
        severity=RiskSeverity.MEDIUM,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        description="Hardcoded or logged JSON Web Token (JWT) discovered in asset. May allow unauthorized session replay if unexpired.",
        remediation="Do not hardcode authentication tokens. Store active session credentials in secure, HttpOnly session cookies.",
    ),
    # =========================================================================
    # 7. PERSONALLY IDENTIFIABLE INFORMATION (PII)
    # =========================================================================
    SecretRule(
        name="Payment Card Number (Luhn Validated)",
        category=SecretCategory.PII,
        severity=RiskSeverity.HIGH,
        pattern=re.compile(
            r"(?<![0-9A-Za-z_./-])(?:\d{4}[ -]){3}\d{4}(?![0-9A-Za-z_./-])"
            r"|(?<![0-9A-Za-z_./-])(?:4\d{15}|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12})(?![0-9A-Za-z_./-])"
        ),
        description="Valid payment card number (Visa, Mastercard, Amex, Discover) identified via IIN/BIN prefix and Luhn Mod-10 checksum validation.",
        remediation="Strictly purge credit card numbers from client logs and web source code to maintain PCI-DSS compliance.",
        min_entropy=2.85,
        custom_validator=lambda s: (
            luhn_checksum(s)
            and bool(
                re.match(
                    r"^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$",
                    re.sub(r"\D", "", s),
                )
            )
        ),
        cwe_id="CWE-359",
    ),
]
