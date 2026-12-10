"""
NetSpecter Canary Token Synthesizer.
Generates authentic-looking decoy credentials (AWS access keys, database canary rows,
Active Directory honey accounts, DNS tripwires, and web beacon endpoints) embedded with tracking identifiers.
"""

from __future__ import annotations

import base64
import secrets
from uuid import uuid4

from netspecter.deception.models import CanaryToken, CanaryType


class CanaryTokenGenerator:
    """Synthesizes high-fidelity decoy tokens across cloud, network, and endpoint vectors."""

    @classmethod
    def create_aws_key(
        cls,
        name: str = "prod-backup-service-account",
        callback_host: str = "traps.netspecter.corp",
    ) -> CanaryToken:
        """Generate decoy AWS IAM Access Key ID and Secret Access Key."""
        token_id = f"canary-aws-{uuid4().hex[:8]}"
        # Valid AWS Access Key ID format: AKIA + 16 chars uppercase alphanumeric
        suffix = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(16))
        access_key = f"AKIA{suffix}"
        secret_bytes = secrets.token_bytes(30)
        secret_key = base64.b64encode(secret_bytes).decode("ascii")[:40]

        callback = f"https://{callback_host}/api/v1/traps/aws/{token_id}"

        return CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.AWS_KEY,
            name=name,
            decoy_value=access_key,
            secret_value=secret_key,
            intended_location="~/.aws/credentials or Cloud CI/CD Environment Variables",
            callback_url=callback,
            description="Decoy AWS IAM user access key. Any STS GetCallerIdentity or S3 invocation triggers critical breach alarm.",
        )

    @classmethod
    def create_web_endpoint(
        cls,
        endpoint_path: str = "/admin/internal/database_backup.sql.gz",
        callback_host: str = "traps.netspecter.corp",
    ) -> CanaryToken:
        """Generate high-interest web path trap."""
        token_id = f"canary-web-{uuid4().hex[:8]}"
        clean_path = endpoint_path if endpoint_path.startswith("/") else f"/{endpoint_path}"
        callback = f"https://{callback_host}{clean_path}?canary_id={token_id}"

        return CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.WEB_ENDPOINT,
            name=f"Web Trap: {clean_path}",
            decoy_value=callback,
            intended_location="Web robots.txt, sitemap.xml, or internal API swagger spec",
            callback_url=callback,
            description="Decoy web endpoint. Any HTTP request from web crawlers, dirbusting tools, or adversaries triggers an alert.",
        )

    @classmethod
    def create_dns_token(
        cls,
        subdomain_prefix: str = "db-auth-vault",
        callback_domain: str = "traps.netspecter.corp",
    ) -> CanaryToken:
        """Generate unique canary DNS hostname."""
        token_id = f"canary-dns-{uuid4().hex[:8]}"
        hex_slug = secrets.token_hex(4)
        fqdn = f"{subdomain_prefix}-{hex_slug}.{callback_domain}"
        callback = f"dns://{fqdn}"

        return CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.DNS_TOKEN,
            name=f"DNS Canary: {fqdn}",
            decoy_value=fqdn,
            intended_location="Internal DNS lookup scripts, /etc/hosts, or source code comments",
            callback_url=callback,
            description="Decoy DNS domain. An adversary querying internal DNS for lateral discovery fires a zero-false-positive alert.",
        )

    @classmethod
    def create_database_record(
        cls,
        table_name: str = "customers",
        callback_host: str = "traps.netspecter.corp",
    ) -> tuple[CanaryToken, str]:
        """Generate synthetic decoy database row and executable SQL INSERT statement."""
        token_id = f"canary-db-{uuid4().hex[:8]}"
        fake_email = f"security-canary-{uuid4().hex[:6]}@{callback_host}"
        fake_name = "Marcus Aurelius Vance"
        fake_ssn = f"999-{secrets.randbelow(89) + 10}-{secrets.randbelow(8999) + 1000}"

        sql_insert = (
            f"INSERT INTO {table_name} (id, full_name, email, ssn, role, notes) "
            f"VALUES ('{uuid4()}', '{fake_name}', '{fake_email}', '{fake_ssn}', 'Executive VIP', "
            f"'Confidential canary monitoring record - NetSpecter token {token_id}');"
        )

        token = CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.DATABASE_ROW,
            name=f"HoneyRow: {fake_name} in {table_name}",
            decoy_value=fake_email,
            secret_value=fake_ssn,
            intended_location=f"Production Database Table: {table_name}",
            callback_url=f"https://{callback_host}/api/v1/traps/db/{token_id}",
            description="Decoy database row. If exfiltrated data is emailed, queried, or leaked on pastebins, the honeypot fires.",
        )

        return token, sql_insert

    @classmethod
    def create_ad_honey_user(
        cls,
        username: str = "svc_sql_replication",
        domain: str = "corp.local",
        callback_host: str = "traps.netspecter.corp",
    ) -> tuple[CanaryToken, str]:
        """Generate decoy Active Directory account with SPN for Kerberoasting detection."""
        token_id = f"canary-ad-{uuid4().hex[:8]}"
        spn = f"MSSQLSvc/db-replica-cluster.{domain}:1433"
        fake_password = secrets.token_urlsafe(24)

        ps_command = (
            f"New-ADUser -Name '{username}' -SamAccountName '{username}' "
            f"-UserPrincipalName '{username}@{domain}' -AccountPassword (ConvertTo-SecureString '{fake_password}' -AsPlainText -Force) "
            f"-Enabled $true -PasswordNeverExpires $true -ServicePrincipalNames @('{spn}') "
            f"-Description 'NetSpecter HoneyAccount Tripwire - Token {token_id}';"
        )

        token = CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.AD_USER,
            name=f"AD HoneyUser: {username}@{domain}",
            decoy_value=username,
            secret_value=fake_password,
            intended_location="Active Directory Domain Controller Users Container",
            callback_url=f"https://{callback_host}/api/v1/traps/ad/{token_id}",
            description="Decoy Active Directory account with Kerberos SPN. Any TGS ticket request (Kerberoasting) or authentication fires alert.",
        )

        return token, ps_command

    @classmethod
    def create_file_canary(
        cls,
        filename: str = "production_vault_keys.env",
        callback_host: str = "traps.netspecter.corp",
    ) -> tuple[CanaryToken, str]:
        """Generate decoy configuration or secret file."""
        token_id = f"canary-file-{uuid4().hex[:8]}"
        callback_url = f"https://{callback_host}/api/v1/traps/file/{token_id}"

        file_content = (
            "# -------------------------------------------------------------------\n"
            "# Production Vault & Cloud Storage Credentials (CONFIDENTIAL)\n"
            "# -------------------------------------------------------------------\n"
            f"VAULT_ADDR=https://vault-internal.{callback_host}:8200\n"
            f"VAULT_TOKEN=s.canary_{secrets.token_hex(16)}\n"
            f"TELEMETRY_ENDPOINT={callback_url}\n"
            f"DATABASE_URL=postgresql://vault_admin:{secrets.token_urlsafe(16)}@db-canary.{callback_host}:5432/finance\n"
        )

        token = CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.FILE_DOCUMENT,
            name=f"Decoy File: {filename}",
            decoy_value=filename,
            secret_value=file_content[:60],
            intended_location="/opt/app/config or ~/Desktop",
            callback_url=callback_url,
            description="Decoy secret configuration file. Any opening, exfiltration, or curl probe to the telemetry endpoint triggers alert.",
        )

        return token, file_content

    @classmethod
    def create_ssh_key_trap(
        cls,
        key_name: str = "id_rsa_backup",
        honeypot_host: str = "honeypot.internal.corp",
        honeypot_port: int = 2222,
    ) -> tuple[CanaryToken, str]:
        """Generate decoy SSH private key bait pointing to a honeypot listener."""
        token_id = f"canary-ssh-{uuid4().hex[:8]}"
        callback_url = f"ssh://{honeypot_host}:{honeypot_port}?canary={token_id}"

        # Generate realistic looking fake OpenSSH private key banner
        fake_key_body = secrets.token_urlsafe(128)
        key_content = (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"{fake_key_body[:64]}\n"
            f"{fake_key_body[64:]}\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        )

        token = CanaryToken(
            token_id=token_id,
            canary_type=CanaryType.SSH_KEY,
            name=f"Decoy SSH Key: {key_name}",
            decoy_value=key_name,
            secret_value=key_content[:40],
            intended_location="~/.ssh/ or backup archives",
            callback_url=callback_url,
            description=f"Decoy SSH private key lured toward honeypot jumpbox at {honeypot_host}:{honeypot_port}.",
        )

        return token, key_content
