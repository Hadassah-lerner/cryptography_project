"""
Symmetric decryption utilities (DES, 3DES, and AES in CBC mode).

Part of the end-of-course cryptography project (symmetric encryption stage).
Provides functions to load encrypted payloads, verify metadata, decrypt
ciphertext back into readable text, and optionally save the plaintext.
"""

import base64
import json
from pathlib import Path

from Crypto.Util.Padding import unpad

from crypto.constants import BLOCK_SIZES, CIPHER_CLASSES
from crypto.storage import (
    load_encrypted_data,
    save_plaintext,
)
from crypto.validation import (
    validate_algorithm,
    validate_key,
    validate_encrypted_data,
)


def _load_encrypted_input(encrypted_data):
    """Load encrypted data from a dictionary, JSON string or file path."""

    if isinstance(encrypted_data, dict):
        return encrypted_data

    if isinstance(encrypted_data, Path):
        return load_encrypted_data(encrypted_data)

    if isinstance(encrypted_data, str):
        stripped = encrypted_data.strip()

        # First check whether the string represents an existing file.
        path = Path(stripped)

        try:
            if path.is_file():
                return load_encrypted_data(path)
        except OSError:
            # An invalid path will be handled as invalid JSON below.
            pass

        # Otherwise, try to parse it as JSON.
        try:
            data = json.loads(stripped)

        except json.JSONDecodeError as error:
            raise ValueError(
                "Encrypted input is neither an existing file "
                "nor a valid JSON string."
            ) from error

        if not isinstance(data, dict):
            raise ValueError("Encrypted JSON must contain an object.")

        return data

    raise ValueError(
        "Encrypted data must be a dictionary, JSON string or file path."
    )


def decrypt_data(algorithm, key, encrypted_data, output_path=None):
    """
    Decrypt data using DES, 3DES or AES in CBC mode.

    Args:
        algorithm: Selected encryption algorithm.
        key: Encryption key as bytes.
        encrypted_data: Dictionary, JSON string or file path.
        output_path: Optional path for saving decrypted plaintext.

    Returns:
        Decrypted plaintext as a string.
    """

    # Validate the selected algorithm and key.
    algorithm = validate_algorithm(algorithm)
    key = validate_key(algorithm, key)

    # Load the encrypted data.
    encrypted_data = _load_encrypted_input(encrypted_data)

    # Validate the encrypted data structure and metadata.
    encrypted_algorithm = validate_encrypted_data(encrypted_data)

    # Ensure the selected algorithm matches the encrypted data.
    if encrypted_algorithm != algorithm:
        raise ValueError(
            "The selected algorithm does not match the encrypted data."
        )

    # Decode Base64 values.
    try:
        iv = base64.b64decode(
            encrypted_data["iv"],
            validate=True,
        )

        ciphertext = base64.b64decode(
            encrypted_data["ciphertext"],
            validate=True,
        )

    except (ValueError, TypeError) as error:
        raise ValueError(
            "Invalid Base64 encoding in encrypted data."
        ) from error

    # Validate IV length.
    block_size = BLOCK_SIZES[algorithm]

    if len(iv) != block_size:
        raise ValueError(
            f"Invalid IV length for {algorithm}. "
            f"Expected {block_size} bytes."
        )

    # Validate ciphertext length.
    if not ciphertext or len(ciphertext) % block_size != 0:
        raise ValueError("Invalid ciphertext length.")

    # Decrypt the ciphertext.
    cipher_class = CIPHER_CLASSES[algorithm]

    cipher = cipher_class.new(
        key,
        cipher_class.MODE_CBC,
        iv=iv,
    )

    try:
        padded_plaintext = cipher.decrypt(ciphertext)

        plaintext_bytes = unpad(
            padded_plaintext,
            block_size,
        )

        plaintext = plaintext_bytes.decode("utf-8")

    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(
            "Decryption failed. The key may be incorrect "
            "or the encrypted data may be corrupted."
        ) from error

    # Save decrypted plaintext if an output path was provided.
    if output_path is not None:
        save_plaintext(output_path, plaintext)

    return plaintext
