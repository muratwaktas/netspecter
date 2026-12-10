"""
NetSpecter Decoy Breadcrumb Engine.
Synthesizes and plants forensic lures (fake SSH configs, AWS credential files, bash history commands, .env secrets)
designed to entice adversaries into interacting with canary tokens and honeypots.
"""

from __future__ import annotations

import logging

from netspecter.deception.models import Breadcrumb, BreadcrumbType, CanaryToken

logger = logging.getLogger(__name__)


class BreadcrumbEngine:
    """Creates forensic lures and compiles deployment scripts for endpoint deception seeding."""

    @classmethod
    def generate_breadcrumbs_for_tokens(
        cls,
        tokens: list[CanaryToken],
        honeypot_host: str = "honeypot.internal.corp",
    ) -> list[Breadcrumb]:
        """Generate corresponding forensic breadcrumbs for a collection of canary tokens."""
        breadcrumbs: list[Breadcrumb] = []

        for token in tokens:
            if token.canary_type.value == "AWS_KEY":
                content = (
                    f"[production-backup]\n"
                    f"aws_access_key_id = {token.decoy_value}\n"
                    f"aws_secret_access_key = {token.secret_value or 'SECRET_KEY_PLACEHOLDER'}\n"
                    f"region = us-east-1\n"
                )
                breadcrumbs.append(
                    Breadcrumb(
                        breadcrumb_type=BreadcrumbType.AWS_CREDENTIALS_FILE,
                        target_path="~/.aws/credentials",
                        injected_content=content,
                        associated_token_id=token.token_id,
                        description="Appends decoy AWS credentials into user AWS config directory.",
                    )
                )

            elif token.canary_type.value == "SSH_KEY":
                content = (
                    f"Host internal-vault-jumpbox\n"
                    f"    HostName {honeypot_host}\n"
                    f"    Port 2222\n"
                    f"    User root\n"
                    f"    IdentityFile ~/.ssh/id_rsa_backup\n"
                )
                breadcrumbs.append(
                    Breadcrumb(
                        breadcrumb_type=BreadcrumbType.SSH_CONFIG_ENTRY,
                        target_path="~/.ssh/config",
                        injected_content=content,
                        associated_token_id=token.token_id,
                        description="Adds decoy jumpbox entry in ~/.ssh/config directing attacker to SSH honeypot.",
                    )
                )

            elif token.canary_type.value == "FILE_DOCUMENT":
                content = (
                    f"# Legacy Production Environment\n"
                    f"DEPLOYMENT_ENV=production\n"
                    f"CANARY_ENDPOINT={token.callback_url}\n"
                    f"ADMIN_KEY={token.secret_value or 'secret_key'}\n"
                )
                breadcrumbs.append(
                    Breadcrumb(
                        breadcrumb_type=BreadcrumbType.ENV_FILE_SECRET,
                        target_path="/var/www/html/.env",
                        injected_content=content,
                        associated_token_id=token.token_id,
                        description="Seeds a decoy .env configuration file in web root.",
                    )
                )

            elif token.canary_type.value == "WEB_ENDPOINT":
                content = f"curl -s -k '{token.decoy_value}' > /tmp/backup_check.log"
                breadcrumbs.append(
                    Breadcrumb(
                        breadcrumb_type=BreadcrumbType.BASH_HISTORY_ENTRY,
                        target_path="~/.bash_history",
                        injected_content=content,
                        associated_token_id=token.token_id,
                        description="Appends a decoy curl command into shell history enticing attacker to replay.",
                    )
                )

        return breadcrumbs

    @classmethod
    def compile_seeding_script(
        cls,
        breadcrumbs: list[Breadcrumb],
        os_platform: str = "linux",
    ) -> str:
        """Compile a standalone deployment script to deposit breadcrumbs on endpoints."""
        if os_platform.lower() in ("windows", "win"):
            lines = [
                "# -------------------------------------------------------------------------",
                "# NetSpecter Cyber Deception Grid: Windows Breadcrumb Seeding Script",
                "# -------------------------------------------------------------------------",
                "$ErrorActionPreference = 'SilentlyContinue'",
                "Write-Host '[*] Seeding forensic deception breadcrumbs...'",
                "",
            ]
            for b in breadcrumbs:
                clean_content = b.injected_content.replace("`", "``").replace('"', '`"')
                lines.extend(
                    [
                        f"# Lure: {b.description}",
                        f"$target = [System.Environment]::ExpandEnvironmentVariables('{b.target_path.replace('~', '$env:USERPROFILE')}')",
                        "if (!(Test-Path (Split-Path $target))) { New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null }",
                        f'@"\n{clean_content}\n"@ | Out-File -FilePath $target -Append -Encoding utf8',
                        "",
                    ]
                )
            lines.append("Write-Host '[+] Deception breadcrumbs successfully planted.'")
            return "\n".join(lines)

        # Linux bash script
        lines = [
            "#!/usr/bin/env bash",
            "# -------------------------------------------------------------------------",
            "# NetSpecter Cyber Deception Grid: Linux Breadcrumb Seeding Script",
            "# -------------------------------------------------------------------------",
            "set -euo pipefail",
            "echo '[*] Seeding forensic deception breadcrumbs across endpoint...'",
            "",
        ]
        for b in breadcrumbs:
            expanded_path = b.target_path.replace("~", "$HOME")
            lines.extend(
                [
                    f"# Lure: {b.description}",
                    f"mkdir -p $(dirname {expanded_path})",
                    f"cat << 'EOF' >> {expanded_path}",
                    b.injected_content.strip(),
                    "EOF",
                    "",
                ]
            )
        lines.append("echo '[+] Deception breadcrumbs successfully planted.'")
        return "\n".join(lines)
