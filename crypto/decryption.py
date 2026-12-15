
import base64
import binascii
import json
from pathlib import Path

from Crypto.Cipher import AES, DES, DES3
from Crypto.Util.Padding import unpad

from .storage import load_encrypted_data, save_plaintext
from .validation import (
    validate_algorithm,
    validate_key,
    validate_encrypted_data,
)


BLOCK_SIZES = {
    "DES": 8,
    "3DES": 8,
    "AES": 16,
}

CIPHER_CLASSES = {
    "DES": DES,
    "3DES": DES3,
    "AES": AES,
}


def decrypt_data(algorithm, key, encrypted_data, output_path=None):
    """
    Decrypt data using DES, 3DES, or AES in CBC mode.

    encrypted_data can be:
    - A dictionary containing encrypted data.
    - A JSON string containing encrypted data.
    - A Path or string representing a JSON file path.

    Returns the decrypted plaintext as a string.
    """

    # Validate algorithm and encryption key.
    algorithm = validate_algorithm(algorithm)
    key = validate_key(algorithm, key)

    # Load encrypted data from a dictionary, JSON string, or file.
    if isinstance(encrypted_data, dict):
        pass

    elif isinstance(encrypted_data, Path):
        encrypted_data = load_encrypted_data(encrypted_data)

    elif isinstance(encrypted_data, str):
        try:
            encrypted_data = json.loads(encrypted_data)

        except json.JSONDecodeError:
            # If the string is not valid JSON, treat it as a file path.
            encrypted_data = load_encrypted_data(encrypted_data)

    else:
        raise ValueError(
            "Encrypted data must be a dictionary, JSON string, or file path."
        )

    # Validate the encrypted data structure.
    validate_encrypted_data(encrypted_data)

    # Ensure that the selected algorithm matches the encrypted data.
    encrypted_algorithm = validate_algorithm(
        encrypted_data["algorithm"]
    )

    if encrypted_algorithm != algorithm:
        raise ValueError(
            "The selected algorithm does not match the encrypted data."
        )

    # Decode the Base64-encoded IV and ciphertext.
    try:
        iv = base64.b64decode(
            encrypted_data["iv"],
            validate=True
        )

        ciphertext = base64.b64decode(
            encrypted_data["ciphertext"],
            validate=True
        )

    except (binascii.Error, ValueError) as error:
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
        raise ValueError(
            "Invalid ciphertext length."
        )

    # Create the cipher and decrypt the ciphertext.
    cipher_class = CIPHER_CLASSES[algorithm]

    cipher = cipher_class.new(
        key,
        cipher_class.MODE_CBC,
        iv
    )

    try:
        padded_plaintext = cipher.decrypt(ciphertext)

        # Remove PKCS7 padding.
        plaintext_bytes = unpad(
            padded_plaintext,
            block_size
        )

        # Convert decrypted bytes back to a string.
        plaintext = plaintext_bytes.decode("utf-8")

    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(
            "Decryption failed. The key may be incorrect "
            "or the encrypted data may be corrupted."
        ) from error

    # Save the decrypted plaintext if an output path was provided.
    if output_path is not None:
        save_plaintext(output_path, plaintext)

    return plaintext
