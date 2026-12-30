
"""
Digital certificate creation and verification.

Certificates contain the server name, server public key,
issuer name, and a digital signature created by the CA.

Signatures use RSA-PSS with SHA-256.
"""

import json
from pathlib import Path

from Crypto.PublicKey import RSA

from crypto.signatures import sign_data, verify_signature
from crypto.ca_keys import (
    load_ca_private_key,
    load_ca_public_key,
)


CERTIFICATES_DIR = Path("certificates")
SERVER_CERTIFICATE_PATH = CERTIFICATES_DIR / "server_certificate.json"


def _canonicalize_certificate(certificate_data):
    """
    Convert certificate fields into a deterministic byte representation.

    The signature field is excluded from the signed data.
    """

    unsigned_data = {
        "server_name": certificate_data["server_name"],
        "public_key": certificate_data["public_key"],
        "issuer_name": certificate_data["issuer_name"],
    }

    canonical_json = json.dumps(
        unsigned_data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return canonical_json.encode("utf-8")


def create_certificate(
    server_name,
    server_public_key,
    issuer_name="Course CA",
    ca_private_key=None,
    output_path=SERVER_CERTIFICATE_PATH,
):
    """
    Create and sign a server certificate.

    The CA private key signs the server identity and public key.
    """

    if not isinstance(server_name, str) or not server_name.strip():
        raise ValueError("Server name must be a non-empty string.")

    if not isinstance(issuer_name, str) or not issuer_name.strip():
        raise ValueError("Issuer name must be a non-empty string.")

    if (
        not callable(getattr(server_public_key, "export_key", None))
        or not callable(getattr(server_public_key, "can_encrypt", None))
        or not server_public_key.can_encrypt()
    ):
        raise ValueError("A valid RSA server public key is required.")

    if server_public_key.has_private():
        raise ValueError("The server certificate must contain a public key only.")

    if ca_private_key is None:
        ca_private_key = load_ca_private_key()

    if (
        not callable(getattr(ca_private_key, "has_private", None))
        or not ca_private_key.has_private()
    ):
        raise ValueError("A valid CA private key is required.")

    public_key_pem = server_public_key.export_key().decode("ascii")

    certificate_data = {
        "server_name": server_name.strip(),
        "public_key": public_key_pem,
        "issuer_name": issuer_name.strip(),
    }

    signed_data = _canonicalize_certificate(certificate_data)

    signature = sign_data(
        signed_data,
        private_key=ca_private_key,
    )

    certificate = {
        **certificate_data,
        "signature": signature,
    }

    if output_path is not None:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with output_path.open("w", encoding="utf-8") as file:
            json.dump(
                certificate,
                file,
                indent=4,
                ensure_ascii=False,
            )

    return certificate


def verify_certificate(certificate, ca_public_key=None):
    """
    Verify a server certificate using the trusted CA public key.

    Returns True if the certificate structure and signature are valid.
    """

    if not isinstance(certificate, dict):
        raise ValueError("Certificate must be a dictionary.")

    required_fields = {
        "server_name",
        "public_key",
        "issuer_name",
        "signature",
    }

    if set(certificate.keys()) != required_fields:
        return False

    for field in ("server_name", "public_key", "issuer_name", "signature"):
        if not isinstance(certificate[field], str) or not certificate[field].strip():
            return False

    try:
        server_public_key = RSA.import_key(certificate["public_key"].encode("ascii"))

        if server_public_key.has_private() or not server_public_key.can_encrypt():
            return False

        signed_data = _canonicalize_certificate(certificate)

    except (ValueError, TypeError, KeyError, UnicodeEncodeError):
        return False

    if ca_public_key is None:
        ca_public_key = load_ca_public_key()

    return verify_signature(
        signed_data,
        certificate["signature"],
        public_key=ca_public_key,
    )
