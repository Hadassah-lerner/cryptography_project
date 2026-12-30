
"""
Digital signature utilities using RSA-PSS with SHA-256.

These functions are independent of key storage.
The caller must explicitly provide the appropriate RSA key.
"""

import base64
import binascii

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


MIN_RSA_KEY_SIZE = 2048


def _validate_private_key(private_key):
    """Validate an RSA private key suitable for signing."""

    if not isinstance(private_key, RSA.RsaKey):
        raise ValueError("A valid RSA private key is required.")

    if not private_key.has_private():
        raise ValueError("A valid RSA private key is required.")

    if private_key.size_in_bits() < MIN_RSA_KEY_SIZE:
        raise ValueError("RSA key must be at least 2048 bits.")


def _validate_public_key(public_key):
    """Validate an RSA public key suitable for signature verification."""

    if not isinstance(public_key, RSA.RsaKey):
        raise ValueError("A valid RSA public key is required.")

    if public_key.has_private():
        raise ValueError("A public key without private components is required.")

    if public_key.size_in_bits() < MIN_RSA_KEY_SIZE:
        raise ValueError("RSA key must be at least 2048 bits.")


def sign_data(data, private_key):
    """
    Sign bytes using RSA-PSS with SHA-256.

    Args:
        data: Bytes to sign.
        private_key: RSA private key.

    Returns:
        Base64-encoded digital signature.
    """

    if not isinstance(data, bytes):
        raise ValueError("Data to sign must be bytes.")

    _validate_private_key(private_key)

    try:
        digest = SHA256.new(data)
        signer = pss.new(private_key)
        signature = signer.sign(digest)

    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError("Failed to create digital signature.") from error

    return base64.b64encode(signature).decode("ascii")


def verify_signature(data, signature, public_key):
    """
    Verify a Base64 RSA-PSS signature using SHA-256.

    Args:
        data: Original bytes that were signed.
        signature: Base64-encoded digital signature.
        public_key: RSA public key without private components.

    Returns:
        True if the signature is valid, otherwise False.

    Raises:
        ValueError: If the input data or public key is invalid.
    """

    if not isinstance(data, bytes):
        raise ValueError("Data to verify must be bytes.")

    if not isinstance(signature, str):
        raise ValueError("Signature must be a Base64 string.")

    _validate_public_key(public_key)

    try:
        signature_bytes = base64.b64decode(
            signature,
            validate=True,
        )

        digest = SHA256.new(data)
        verifier = pss.new(public_key)
        verifier.verify(digest, signature_bytes)

        return True

    except (ValueError, TypeError, binascii.Error):
        return False
