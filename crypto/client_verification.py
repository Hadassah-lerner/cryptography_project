"""
Client-side verification of the server certificate.

The client trusts the server's public key only after verifying
the certificate with the trusted CA public key.
"""

import json
from pathlib import Path

from Crypto.PublicKey import RSA

from crypto.ca_keys import load_ca_public_key
from crypto.certificate import verify_certificate


def load_server_certificate(certificate_path):
    """
    Load the server certificate from a JSON file.
    """
    certificate_path = Path(certificate_path)

    if not certificate_path.is_file():
        raise FileNotFoundError(
            f"Server certificate not found: {certificate_path}"
        )

    try:
        with certificate_path.open("r", encoding="utf-8") as file:
            certificate = json.load(file)
    except (json.JSONDecodeError, OSError) as error:
        raise ValueError("Failed to read the server certificate.") from error

    if not isinstance(certificate, dict):
        raise ValueError("The server certificate must be a JSON object.")

    return certificate


def get_verified_server_public_key(
    certificate_path,
    ca_public_key=None
):
    """
    Verify the server certificate and return its public key.

    The server public key is returned only if the CA signature is valid.
    """
    certificate = load_server_certificate(certificate_path)

    # The client uses its trusted CA public key.
    # It must never need the CA private key.
    if ca_public_key is None:
        ca_public_key = load_ca_public_key()

    if not verify_certificate(certificate, ca_public_key):
        raise ValueError(
            "Server certificate verification failed. "
            "The server cannot be trusted."
        )

    try:
        server_public_key = RSA.import_key(
            certificate["public_key"].encode("utf-8")
        )
    except (ValueError, IndexError, TypeError, KeyError) as error:
        raise ValueError(
            "The server public key in the certificate is invalid."
        ) from error

    if server_public_key.has_private():
        raise ValueError(
            "The certificate must contain only the server public key."
        )

    if not server_public_key.can_encrypt():
        raise ValueError(
            "The server public key cannot be used for encryption."
        )

    return server_public_key