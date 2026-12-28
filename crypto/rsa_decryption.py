"""
Asymmetric RSA decryption utilities using OAEP with SHA-256.

Part of the end-of-course cryptography project (RSA stage). 
Loads RSA encrypted payloads, validates key and metadata constraints, 
decrypts the ciphertext with a private key, and optionally saves the plaintext.
"""

import base64
import json
from pathlib import Path

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

from crypto.constants import (
    RSA_ALGORITHM,
    RSA_PADDING,
    RSA_HASH_NAME,
)
from crypto.storage import (
    load_encrypted_data,
    save_plaintext,
)
from crypto.rsa_utils import load_private_key


def _load_rsa_input(encrypted_input):
    """Load RSA encrypted data from a dictionary, file or JSON string."""

    if isinstance(encrypted_input, dict):
        return encrypted_input

    if isinstance(encrypted_input, Path):
        return load_encrypted_data(encrypted_input)

    if isinstance(encrypted_input, str):
        stripped = encrypted_input.strip()
        path = Path(stripped)

        try:
            if path.is_file():
                return load_encrypted_data(path)
        except OSError:
            pass

        try:
            data = json.loads(stripped)

        except json.JSONDecodeError as error:
            raise ValueError(
                "RSA input is neither an existing file nor valid JSON."
            ) from error

        if not isinstance(data, dict):
            raise ValueError("RSA encrypted JSON must contain an object.")

        return data

    raise ValueError(
        "Encrypted input must be a dictionary, JSON string or file path."
    )


def decrypt_rsa(encrypted_input, private_key=None, output_path=None):
    """Decrypt RSA-OAEP encrypted data using a private key."""

    encrypted_data = _load_rsa_input(encrypted_input)

    if private_key is None:
        private_key = load_private_key()

    if not callable(getattr(private_key, "size_in_bytes", None)):
        raise ValueError("Invalid RSA private key object.")

    if (
        not callable(getattr(private_key, "has_private", None))
        or not private_key.has_private()
    ):
        raise ValueError("A valid RSA private key is required.")

    if encrypted_data.get("algorithm") != RSA_ALGORITHM:
        raise ValueError("Invalid RSA algorithm metadata.")

    if encrypted_data.get("padding") != RSA_PADDING:
        raise ValueError("Unsupported RSA padding.")

    if encrypted_data.get("hash") != RSA_HASH_NAME:
        raise ValueError("Unsupported RSA hash algorithm.")

    ciphertext_value = encrypted_data.get("ciphertext")

    if not isinstance(ciphertext_value, str):
        raise ValueError("Ciphertext must be a Base64 string.")

    try:
        ciphertext = base64.b64decode(
            ciphertext_value,
            validate=True,
        )

    except (ValueError, TypeError) as error:
        raise ValueError("Invalid Base64 ciphertext.") from error

    if len(ciphertext) != private_key.size_in_bytes():
        raise ValueError("Invalid RSA ciphertext length.")

    cipher = PKCS1_OAEP.new(
        private_key,
        hashAlgo=SHA256,
    )

    try:
        plaintext_bytes = cipher.decrypt(ciphertext)
        plaintext = plaintext_bytes.decode("utf-8")

    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(
            "RSA decryption failed. The private key may be incorrect "
            "or the ciphertext may be corrupted."
        ) from error

    if output_path is not None:
        save_plaintext(output_path, plaintext)

    return plaintext
