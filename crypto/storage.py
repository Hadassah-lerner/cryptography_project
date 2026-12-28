"""
File persistence helpers for encrypted payloads and plaintext output.

Part of the end-of-course cryptography project (shared across encryption
and decryption stages). Reads and writes JSON-formatted ciphertexts and
UTF-8 text files while creating parent directories as needed.
"""

import json
from pathlib import Path


def save_encrypted_data(output_path, encrypted_data):
    """Save encrypted data as a JSON file."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(
            encrypted_data,
            file,
            indent=4,
            ensure_ascii=False,
        )


def load_encrypted_data(input_path):
    """Load encrypted data from a JSON file."""

    input_path = Path(input_path)

    if not input_path.is_file():
        raise FileNotFoundError(
            f"Encrypted file was not found: {input_path}"
        )

    try:
        with input_path.open("r", encoding="utf-8") as file:
            return json.load(file)

    except json.JSONDecodeError as error:
        raise ValueError(
            "The encrypted file contains invalid JSON."
        ) from error


def save_plaintext(output_path, plaintext):
    """Save decrypted plaintext to a text file."""

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        file.write(plaintext)


# Alias for a unified naming convention
def save_decrypted_data(output_path, plaintext):
    return save_plaintext(output_path, plaintext)
