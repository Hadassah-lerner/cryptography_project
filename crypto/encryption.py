"""
Symmetric encryption utilities (DES, 3DES, and AES in CBC mode).

Part of the end-of-course cryptography project (symmetric encryption stage).
Provides functions to validate inputs, generate IVs, apply PKCS7 padding,
encrypt text into JSON-ready payloads, and optionally save the output.
"""

import base64

from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad

from crypto.constants import BLOCK_SIZES, CIPHER_CLASSES
from crypto.validation import (
    validate_algorithm,
    validate_key,
    validate_plaintext,
)
from crypto.storage import save_encrypted_data


def encrypt_data(algorithm, key, plaintext, output_path=None):
    """
    Encrypt plaintext using DES, 3DES or AES in CBC mode.

    Args:
        algorithm: Encryption algorithm.
        key: Encryption key as bytes.
        plaintext: Text to encrypt.
        output_path: Optional path for saving encrypted data.

    Returns:
        Dictionary containing encryption metadata and ciphertext.
    """

    algorithm = validate_algorithm(algorithm)
    key = validate_key(algorithm, key)
    plaintext = validate_plaintext(plaintext)

    cipher_class = CIPHER_CLASSES[algorithm]
    block_size = BLOCK_SIZES[algorithm]

    iv = get_random_bytes(block_size)

    plaintext_bytes = plaintext.encode("utf-8")
    padded_data = pad(plaintext_bytes, block_size)

    cipher = cipher_class.new(
        key,
        cipher_class.MODE_CBC,
        iv=iv,
    )

    ciphertext = cipher.encrypt(padded_data)

    encrypted_data = {
        "algorithm": algorithm,
        "mode": "CBC",
        "padding": "PKCS7",
        "iv": base64.b64encode(iv).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }

    if output_path is not None:
        save_encrypted_data(output_path, encrypted_data)

    return encrypted_data
