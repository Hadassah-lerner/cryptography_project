"""
Input and metadata validation helpers for symmetric cryptography.

Part of the end-of-course cryptography project (symmetric encryption stage).
Checks algorithm names, key types and lengths, 3DES parity/weakness,
plaintext types, and required fields in encrypted payloads.
"""

from Crypto.Cipher import DES3

from crypto.constants import (
    SUPPORTED_SYMMETRIC_ALGORITHMS,
    KEY_LENGTHS,
)


def validate_algorithm(algorithm):
    """Validate that the selected symmetric algorithm is supported."""

    if not isinstance(algorithm, str):
        raise ValueError("Algorithm must be a string.")

    algorithm = algorithm.upper()

    if algorithm not in SUPPORTED_SYMMETRIC_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    return algorithm


def validate_key(algorithm, key):
    """Validate the key type, length and algorithm-specific restrictions."""

    algorithm = validate_algorithm(algorithm)

    if not isinstance(key, bytes):
        raise ValueError("Key must be provided as bytes.")

    if len(key) not in KEY_LENGTHS[algorithm]:
        allowed_lengths = KEY_LENGTHS[algorithm]

        raise ValueError(
            f"Invalid key length for {algorithm}. "
            f"Allowed lengths: {allowed_lengths} bytes."
        )

    if algorithm == "3DES":
        try:
            # Adjust DES parity bits and reject weak or degenerate keys.
            key = DES3.adjust_key_parity(key)

        except ValueError as error:
            raise ValueError(
                "Invalid 3DES key. The key is weak or degenerate."
            ) from error

    return key


def validate_plaintext(plaintext):
    """Validate plaintext input."""

    if not isinstance(plaintext, str):
        raise ValueError("Plaintext must be a string.")

    return plaintext


def validate_encrypted_data(encrypted_data):
    """Validate the structure and metadata of encrypted data."""

    if not isinstance(encrypted_data, dict):
        raise ValueError("Encrypted data must be a dictionary.")

    required_fields = {
        "algorithm",
        "mode",
        "padding",
        "iv",
        "ciphertext",
    }

    missing_fields = required_fields - encrypted_data.keys()

    if missing_fields:
        raise ValueError(
            f"Encrypted data is missing fields: {sorted(missing_fields)}"
        )

    algorithm = validate_algorithm(encrypted_data["algorithm"])

    if encrypted_data["mode"] != "CBC":
        raise ValueError("Unsupported encryption mode.")

    if encrypted_data["padding"] != "PKCS7":
        raise ValueError("Unsupported padding scheme.")

    if not isinstance(encrypted_data["iv"], str):
        raise ValueError("IV must be a Base64 string.")

    if not isinstance(encrypted_data["ciphertext"], str):
        raise ValueError("Ciphertext must be a Base64 string.")

    return algorithm
