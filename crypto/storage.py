
import json
from pathlib import Path


def save_encrypted_data(output_path, encrypted_data):
    """
    Save encrypted data as a JSON file.
    """
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(
            encrypted_data,
            file,
            indent=4
        )


def load_encrypted_data(input_path):
    """
    Load encrypted data from a JSON file.
    """
    path = Path(input_path)

    try:
        with path.open("r", encoding="utf-8") as file:
            encrypted_data = json.load(file)

    except json.JSONDecodeError as error:
        raise ValueError(
            "The encrypted file contains invalid JSON."
        ) from error

    return encrypted_data


def save_plaintext(output_path, plaintext):
    """
    Save decrypted plaintext to a UTF-8 text file.
    """
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        plaintext,
        encoding="utf-8"
    )
