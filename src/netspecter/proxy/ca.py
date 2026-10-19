"""
NetSpecter Dynamic TLS Certificate Authority (CA) Manager.
Generates an ephemeral or persistent Root CA and dynamically issues
cryptographically signed leaf X.509 certificates with Subject Alternative
Names (SAN) for intercepted HTTPS domains on the fly.
"""

from __future__ import annotations

import datetime
import logging
import os
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

logger = logging.getLogger("netspecter.proxy.ca")


class CertificateAuthority:
    """
    Manages the NetSpecter Root CA and issues dynamic per-host SSLContexts.
    """

    def __init__(
        self,
        ca_dir: str | Path | None = None,
        ca_name: str = "NetSpecter Root CA",
        org_name: str = "NetSpecter Security Intelligence",
    ) -> None:
        self.ca_dir = Path(ca_dir) if ca_dir else Path.home() / ".netspecter" / "ca"
        self.ca_name = ca_name
        self.org_name = org_name

        self.ca_cert_path = self.ca_dir / "netspecter_ca.crt"
        self.ca_key_path = self.ca_dir / "netspecter_ca.key"

        self._ca_cert: x509.Certificate | None = None
        self._ca_key: rsa.RSAPrivateKey | None = None

        # In-memory SSLContext cache: host -> ssl.SSLContext
        self._ssl_context_cache: dict[str, ssl.SSLContext] = {}

        self._init_ca()

    def _init_ca(self) -> None:
        """Loads existing CA certificate and key, or generates a fresh keypair."""
        self.ca_dir.mkdir(parents=True, exist_ok=True)

        if self.ca_cert_path.exists() and self.ca_key_path.exists():
            try:
                cert_bytes = self.ca_cert_path.read_bytes()
                key_bytes = self.ca_key_path.read_bytes()
                self._ca_cert = x509.load_pem_x509_certificate(cert_bytes)
                loaded_key = serialization.load_pem_private_key(key_bytes, password=None)
                if isinstance(loaded_key, rsa.RSAPrivateKey):
                    self._ca_key = loaded_key
                    logger.info("loaded_existing_ca_cert path=%s", self.ca_cert_path)
                    return
            except Exception as e:
                logger.warning("failed_to_load_existing_ca error=%s, generating new", e)

        # Generate new Root CA
        self._generate_root_ca()

    def _generate_root_ca(self) -> None:
        """Generates self-signed 2048-bit Root CA valid for 10 years."""
        logger.info("generating_new_root_ca name=%s dir=%s", self.ca_name, self.ca_dir)

        self._ca_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, self.ca_name),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.org_name),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Security Auditing"),
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            ]
        )

        now = datetime.datetime.now(datetime.UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self._ca_key.public_key()),
                critical=False,
            )
        )

        self._ca_cert = builder.sign(self._ca_key, hashes.SHA256())

        # Persist to disk
        cert_pem = self._ca_cert.public_bytes(serialization.Encoding.PEM)
        key_pem = self._ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        self.ca_cert_path.write_bytes(cert_pem)
        self.ca_key_path.write_bytes(key_pem)

        logger.info("root_ca_saved cert=%s key=%s", self.ca_cert_path, self.ca_key_path)

    @property
    def ca_cert(self) -> x509.Certificate:
        if not self._ca_cert:
            raise RuntimeError("Root CA certificate not initialized.")
        return self._ca_cert

    @property
    def ca_cert_pem(self) -> str:
        return self.ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def generate_leaf_cert(self, host: str) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
        """
        Dynamically signs a leaf X.509 certificate for the target hostname
        using the Root CA. Includes Subject Alternative Name (SAN).
        """
        if not self._ca_cert or not self._ca_key:
            raise RuntimeError("Root CA not initialized.")

        clean_host = host.split(":")[0].strip().lower()

        leaf_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, clean_host),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.org_name),
            ]
        )

        now = datetime.datetime.now(datetime.UTC)

        # SAN extensions
        san_names: list[x509.GeneralName] = [x509.DNSName(clean_host)]
        # Add wildcard sibling if subdomains might be requested
        if (
            "." in clean_host
            and not clean_host.startswith("*.")
            and not clean_host.replace(".", "").isdigit()
        ):
            parts = clean_host.split(".")
            if len(parts) >= 2:
                wildcard = f"*.{'.'.join(parts[1:])}"
                san_names.append(x509.DNSName(wildcard))

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [
                        ExtendedKeyUsageOID.SERVER_AUTH,
                        ExtendedKeyUsageOID.CLIENT_AUTH,
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(san_names),
                critical=False,
            )
        )

        leaf_cert = builder.sign(self._ca_key, hashes.SHA256())
        return leaf_cert, leaf_key

    def get_ssl_context(self, host: str) -> ssl.SSLContext:
        """
        Retrieves or creates a cached Python ssl.SSLContext configured
        with a dynamically issued leaf certificate for the target host.
        """
        clean_host = host.split(":")[0].strip().lower()

        if clean_host in self._ssl_context_cache:
            return self._ssl_context_cache[clean_host]

        leaf_cert, leaf_key = self.generate_leaf_cert(clean_host)

        cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
        key_pem = leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )

        # Write to temporary files to load into standard ssl.SSLContext
        with (
            tempfile.NamedTemporaryFile("wb", delete=False, suffix=".crt") as cf,
            tempfile.NamedTemporaryFile("wb", delete=False, suffix=".key") as kf,
        ):
            cf.write(cert_pem)
            cf.flush()
            kf.write(key_pem)
            kf.flush()

            cert_path = cf.name
            key_path = kf.name

        try:
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ssl_context_cache[clean_host] = ctx
            return ctx
        finally:
            try:
                os.remove(cert_path)
                os.remove(key_path)
            except OSError:
                pass
