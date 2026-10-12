"""
NetSpecter AWS Credentials Live Verifier.
Performs AWS STS GetCallerIdentity verification via pure-Python AWS Signature Version 4 (SigV4).
Decodes the 12-digit AWS Account ID directly from AKIA Access Keys using Base32 bitmasks,
and confirms active IAM identities, ARNs, and account IDs when paired with Secret Access Keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any

import httpx

from netspecter.secrets.verifier.base import BaseSecretVerifier
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus

logger = logging.getLogger("netspecter.secrets.verifier.aws")

SECRET_KEY_REGEX = re.compile(
    r"(?i)\baws[_\s]?secret[_\s]?(?:access)?[_\s]?(?:key)?\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
)
ACCESS_KEY_REGEX = re.compile(
    r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"
)


def decode_aws_account_id(access_key: str) -> str | None:
    """
    Mathematically extracts the 12-digit AWS Account ID from an AKIA or ASIA key.
    AWS encodes the account ID in the 16 characters following the prefix via Crockford Base32.
    """
    if (
        not (access_key.startswith("AKIA") or access_key.startswith("ASIA"))
        or len(access_key) != 20
    ):
        return None
    try:
        trimmed = access_key[4:]
        decoded = base64.b32decode(trimmed)
        account_id_bytes = decoded[:6]
        account_id_int = int.from_bytes(account_id_bytes, "big")
        mask = 0x7FFFFFFFFFFF
        acc_num = (account_id_int & mask) >> 7
        return f"{acc_num:012d}"
    except Exception:
        return None


def generate_sigv4_sts_headers(
    access_key: str,
    secret_key: str,
    region: str = "us-east-1",
) -> dict[str, str]:
    """Generate AWS SigV4 signed headers for STS GetCallerIdentity."""
    now = datetime.now(UTC)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    service = "sts"
    host = f"sts.{region}.amazonaws.com" if region != "us-east-1" else "sts.amazonaws.com"
    payload = "Action=GetCallerIdentity&Version=2011-06-15"
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    canonical_headers = (
        f"content-type:application/x-www-form-urlencoded; charset=utf-8\n"
        f"host:{host}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-date"
    canonical_request = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = (
        f"{algorithm}\n{amz_date}\n{credential_scope}\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"{algorithm} Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    return {
        "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        "Host": host,
        "X-Amz-Date": amz_date,
        "Authorization": auth_header,
        "User-Agent": "NetSpecter-Verifier/1.0 (+https://github.com/netspecter)",
    }


class AWSSecretVerifier(BaseSecretVerifier):
    """Active verifier for AWS IAM Access Key pairs and standalone AKIA keys."""

    name = "AWS IAM Credential Verifier"
    provider = "AWS"
    supported_rules = [
        "AWS Access Key ID",
        "AWS Secret Access Key",
    ]

    async def verify(
        self,
        raw_secret: str,
        context: dict[str, Any] | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> VerificationResult:
        context = context or {}
        access_key: str | None = None
        secret_key: str | None = None

        candidate = raw_secret.strip()
        if candidate.startswith(("AKIA", "ASIA", "AROA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA")):
            access_key = candidate
        else:
            secret_key = candidate

        # Try to resolve missing pair from context snippet or variables
        if not secret_key:
            snippet = context.get("snippet", "")
            match = SECRET_KEY_REGEX.search(snippet)
            if match:
                secret_key = match.group(1).strip()
            elif "secret_key" in context:
                secret_key = str(context["secret_key"]).strip()

        if not access_key:
            snippet = context.get("snippet", "")
            match = ACCESS_KEY_REGEX.search(snippet)
            if match:
                access_key = match.group(0).strip()
            elif "access_key" in context:
                access_key = str(context["access_key"]).strip()

        decoded_account = decode_aws_account_id(access_key) if access_key else None

        # Case 1: Both Access Key and Secret Key available -> Full Live STS Verification
        if access_key and secret_key and client:
            headers = generate_sigv4_sts_headers(access_key, secret_key)
            endpoint = f"https://{headers['Host']}/"
            payload = "Action=GetCallerIdentity&Version=2011-06-15"

            try:
                resp = await client.post(endpoint, content=payload, headers=headers)
            except Exception as exc:
                return VerificationResult(
                    status=VerificationStatus.UNVERIFIABLE,
                    provider=self.provider,
                    account_id=decoded_account,
                    error_message=f"Network error contacting AWS STS: {exc}",
                )

            if resp.status_code == 200:
                # Parse XML response
                try:
                    root = ET.fromstring(resp.text)
                    ns = {"sts": "https://sts.amazonaws.com/doc/2011-06-15/"}
                    arn = root.find(".//sts:Arn", ns)
                    user_id = root.find(".//sts:UserId", ns)
                    account = root.find(".//sts:Account", ns)

                    arn_val = arn.text if arn is not None else None
                    user_id_val = user_id.text if user_id is not None else None
                    account_val = account.text if account is not None else decoded_account
                except Exception:
                    arn_val = None
                    user_id_val = None
                    account_val = decoded_account

                return VerificationResult(
                    status=VerificationStatus.VALID,
                    provider=self.provider,
                    account_id=account_val,
                    identity=arn_val or f"IAM Identity ({access_key})",
                    scopes=["sts:GetCallerIdentity", "iam_programmatic_access"],
                    raw_metadata={
                        "arn": arn_val,
                        "user_id": user_id_val,
                        "account_id": account_val,
                        "access_key_id": access_key,
                    },
                )

            # Error from STS
            err_code = "Unknown"
            err_msg = ""
            resp_text = resp.text

            try:
                root = ET.fromstring(resp_text)
                for elem in root.iter():
                    tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                    if tag == "Code" and elem.text:
                        err_code = elem.text.strip()
                    elif tag == "Message" and elem.text:
                        err_msg = elem.text.strip()
            except Exception:
                pass

            if "InvalidClientTokenId" in err_code or "InvalidClientTokenId" in resp_text:
                return VerificationResult(
                    status=VerificationStatus.REVOKED,
                    provider=self.provider,
                    account_id=decoded_account,
                    error_message="AWS Access Key has been deleted or revoked (InvalidClientTokenId)",
                )
            if "SignatureDoesNotMatch" in err_code or "SignatureDoesNotMatch" in resp_text:
                return VerificationResult(
                    status=VerificationStatus.INVALID,
                    provider=self.provider,
                    account_id=decoded_account,
                    error_message="AWS Secret Key does not match Access Key (SignatureDoesNotMatch)",
                )

            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                account_id=decoded_account,
                error_message=f"AWS STS returned HTTP {resp.status_code}: {err_code} {err_msg}".strip(),
            )

        # Case 2: Only Access Key ID available (Standalone)
        if access_key:
            return VerificationResult(
                status=VerificationStatus.UNVERIFIABLE,
                provider=self.provider,
                account_id=decoded_account,
                identity=f"AWS IAM Key ({access_key[:8]}...)",
                scopes=["account_attributed"],
                raw_metadata={
                    "access_key_type": "Long-term IAM User"
                    if access_key.startswith("AKIA")
                    else "STS Session",
                    "decoded_account_id": decoded_account,
                },
                error_message=(
                    f"AWS Access Key ID format verified (Account ID: {decoded_account or 'Unknown'}). "
                    "Secret Key required for live STS authorization."
                ),
            )

        return VerificationResult(
            status=VerificationStatus.UNVERIFIABLE,
            provider=self.provider,
            error_message="Standalone AWS Secret Access Key without paired Access Key ID is unverifiable",
        )
