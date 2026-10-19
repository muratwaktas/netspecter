"""
NetSpecter Interactsh Out-of-Band (OOB) Client.
Full asynchronous implementation of the ProjectDiscovery Interactsh protocol.
Generates RSA 2048-bit keypairs, registers with Interactsh servers, polls encrypted
interaction logs, and decrypts AES-GCM DNS/HTTP callback payloads.
"""

from __future__ import annotations

import base64
import json
import logging
import secrets
import string
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netspecter.oob.models import OobInteraction, OobInteractionType, OobSession

logger = logging.getLogger("netspecter.oob.interactsh")

DEFAULT_INTERACTSH_SERVERS = [
    "https://oast.fun",
    "https://oast.live",
    "https://oast.site",
    "https://oast.online",
]


class InteractshClient:
    """
    Asynchronous client for interacting with public or self-hosted Interactsh servers.
    Provides end-to-end cryptographic confidentiality: interactions are encrypted
    on the server using an ephemeral AES key and the client's RSA public key.
    """

    def __init__(
        self,
        server_url: str | None = None,
        secret_token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.server_url = (server_url or DEFAULT_INTERACTSH_SERVERS[0]).rstrip("/")
        self.secret_token = secret_token or ""
        self.timeout = timeout
        self.http_client = httpx.AsyncClient(timeout=self.timeout, verify=False)

        # Cryptographic state
        self._private_key: rsa.RSAPrivateKey | None = None
        self._public_key: rsa.RSAPublicKey | None = None
        self._correlation_id: str = ""
        self._registered_domain: str = ""
        self._session: OobSession | None = None

    @property
    def session(self) -> OobSession | None:
        return self._session

    @property
    def correlation_id(self) -> str:
        return self._correlation_id

    @property
    def domain(self) -> str:
        return self._registered_domain

    async def register(self) -> OobSession:
        """
        Generates RSA keypair and registers a new session on the Interactsh server.
        Returns the initialized OobSession.
        """
        # 1. Generate RSA-2048 key pair
        self._private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self._public_key = self._private_key.public_key()

        # DER format SubjectPublicKeyInfo
        pub_der = self._public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pub_b64 = base64.b64encode(pub_der).decode("ascii")

        # 2. Generate random 20-char lowercase alphanumeric correlation ID
        chars = string.ascii_lowercase + string.digits
        self._correlation_id = "".join(secrets.choice(chars) for _ in range(20))

        # 3. Register payload
        payload = {
            "public-key": pub_b64,
            "secret-token": self.secret_token,
            "correlation-id": self._correlation_id,
        }

        logger.info(
            "interactsh_registering server=%s correlation_id=%s",
            self.server_url,
            self._correlation_id,
        )

        reg_url = f"{self.server_url}/register"
        resp = await self.http_client.post(reg_url, json=payload)

        if resp.status_code not in (200, 201):
            msg = f"Failed to register on Interactsh server {self.server_url}: HTTP {resp.status_code} {resp.text}"
            logger.error(
                "interactsh_register_failed status=%d text=%s", resp.status_code, resp.text
            )
            raise RuntimeError(msg)

        # Extract root domain from server host
        server_host = self.server_url.split("://")[-1].split(":")[0]
        # In Interactsh, the full wildcard host is <correlation_id>.<server_domain>
        self._registered_domain = f"{self._correlation_id}.{server_host}"

        self._session = OobSession(
            server_url=self.server_url,
            domain=self._registered_domain,
            correlation_id=self._correlation_id,
            secret_token=self.secret_token,
            is_local=False,
        )

        logger.info("interactsh_registered_successfully domain=%s", self._registered_domain)
        return self._session

    async def poll(self) -> list[OobInteraction]:
        """
        Polls the server for new encrypted interaction records, decrypts them using
        the local private RSA key and AES-GCM, and returns parsed OobInteraction objects.
        """
        if not self._session or not self._private_key:
            raise RuntimeError("Interactsh client is not registered.")

        poll_url = f"{self.server_url}/poll"
        params: dict[str, str] = {"id": self._correlation_id}
        if self.secret_token:
            params["secret"] = self.secret_token

        try:
            resp = await self.http_client.get(poll_url, params=params)
            if resp.status_code != 200:
                logger.debug("interactsh_poll_status status=%d", resp.status_code)
                return []

            data = resp.json()
        except Exception as e:
            logger.debug("interactsh_poll_error error=%s", e)
            return []

        # Server response format: {"data": [...], "aes_key": [...]}
        enc_datas = data.get("data", [])
        enc_keys = data.get("aes_key", [])

        if not enc_datas or not enc_keys:
            return []

        interactions: list[OobInteraction] = []

        for enc_data_b64, enc_key_b64 in zip(enc_datas, enc_keys, strict=False):
            try:
                decrypted_json_str = self._decrypt_interaction(enc_data_b64, enc_key_b64)
                if not decrypted_json_str:
                    continue

                item = json.loads(decrypted_json_str)
                interaction = self._parse_interaction_payload(item)
                interactions.append(interaction)
                self._session.interactions_received.append(interaction)
            except Exception as e:
                logger.warning("interactsh_decrypt_failed error=%s", e)
                continue

        if interactions:
            logger.info("interactsh_interactions_captured count=%d", len(interactions))

        return interactions

    def _decrypt_interaction(self, enc_data_b64: str, enc_key_b64: str) -> str | None:
        """Decrypts a single interaction record using RSA-OAEP + AES-GCM."""
        if not self._private_key:
            return None

        # 1. Decrypt AES key with RSA private key (OAEP SHA-256)
        enc_aes_key = base64.b64decode(enc_key_b64)
        aes_key = self._private_key.decrypt(
            enc_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # 2. Decrypt data with AES-GCM
        enc_data = base64.b64decode(enc_data_b64)
        if len(enc_data) < 12:
            return None

        iv = enc_data[:12]
        ciphertext_and_tag = enc_data[12:]

        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, None)
        return plaintext.decode("utf-8", errors="ignore")

    def _parse_interaction_payload(self, item: dict[str, Any]) -> OobInteraction:
        """Transforms decrypted Interactsh dictionary into an OobInteraction model."""
        protocol_str = item.get("protocol", "dns").lower()
        type_map = {
            "dns": OobInteractionType.DNS,
            "http": OobInteractionType.HTTP,
            "https": OobInteractionType.HTTPS,
            "smtp": OobInteractionType.SMTP,
            "ldap": OobInteractionType.LDAP,
            "ftp": OobInteractionType.FTP,
        }
        interaction_type = type_map.get(protocol_str, OobInteractionType.UNKNOWN)

        full_id = item.get("full-id", "")
        # Extract token from subdomain
        token = full_id.split(".")[0] if "." in full_id else full_id

        remote_addr = item.get("remote-address", "")
        client_ip = remote_addr.split(":")[0] if ":" in remote_addr else remote_addr
        client_port = None
        if ":" in remote_addr:
            try:
                client_port = int(remote_addr.split(":")[-1])
            except ValueError:
                pass

        raw_request = item.get("raw-request", "")

        return OobInteraction(
            token=token,
            interaction_type=interaction_type,
            protocol=protocol_str.upper(),
            client_ip=client_ip,
            client_port=client_port,
            query=full_id,
            q_type=item.get("q-type", ""),
            http_raw_request=raw_request,
            raw_data=item,
        )

    async def deregister(self) -> None:
        """Deregisters the session from the Interactsh server."""
        if not self._session or not self._correlation_id:
            return

        dereg_url = f"{self.server_url}/deregister"
        payload = {
            "correlation-id": self._correlation_id,
            "secret-token": self.secret_token,
        }
        try:
            await self.http_client.post(dereg_url, json=payload)
        except Exception:
            pass

    async def aclose(self) -> None:
        """Closes the underlying HTTP client."""
        await self.http_client.aclose()
