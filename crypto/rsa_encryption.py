"""
Asymmetric RSA encryption utilities using OAEP with SHA-256.

Part of the end-of-course cryptography project (RSA stage). 
Validates plaintext length against RSA-OAEP bounds, 
encrypts text with a public key, and optionally saves the resulting JSON payload.
"""

import base64

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

from crypto.constants import (
    RSA_ALGORITHM,
    RSA_PADDING,
    RSA_HASH_NAME,
)
from crypto.storage import save_encrypted_data
from crypto.rsa_utils import load_public_key


def encrypt_rsa(plaintext, public_key=None, output_path=None):
    """Encrypt plaintext using RSA-OAEP with SHA-256."""

    if not isinstance(plaintext, str):
        raise ValueError("Plaintext must be a string.")

    if public_key is None:
        public_key = load_public_key()

    if not callable(getattr(public_key, "size_in_bytes", None)):
        raise ValueError("Invalid RSA public key object.")

    if (
        not callable(getattr(public_key, "can_encrypt", None))
        or not public_key.can_encrypt()
    ):
        raise ValueError("A valid RSA public key is required.")

    plaintext_bytes = plaintext.encode("utf-8")

    key_size = public_key.size_in_bytes()
    hash_size = SHA256.digest_size

    maximum_length = key_size - (2 * hash_size) - 2

    if len(plaintext_bytes) > maximum_length:
        raise ValueError(
            f"Plaintext is too long. Maximum allowed length is "
            f"{maximum_length} bytes for this RSA key."
        )

    cipher = PKCS1_OAEP.new(
        public_key,
        hashAlgo=SHA256,
    )

    ciphertext = cipher.encrypt(plaintext_bytes)

    encrypted_data = {
        "algorithm": RSA_ALGORITHM,
        "padding": RSA_PADDING,
        "hash": RSA_HASH_NAME,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }

    if output_path is not None:
        save_encrypted_data(output_path, encrypted_data)

    return encrypted_data
