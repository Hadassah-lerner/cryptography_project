
from Crypto.Cipher import DES3


SUPPORTED_ALGORITHMS = {
    "DES",
    "3DES",
    "AES"
}


KEY_LENGTHS = {
    "DES": [8],
    "3DES": [16, 24],
    "AES": [16, 24, 32]
}


def validate_algorithm(algorithm):
    """
    Validate and normalize the encryption algorithm.
    """

    if not isinstance(algorithm, str):
        raise ValueError("Algorithm must be a string.")

    algorithm = algorithm.strip().upper()

    if algorithm == "DES3":
        algorithm = "3DES"

    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported algorithm: {algorithm}. "
            "Supported algorithms are DES, 3DES and AES."
        )

    return algorithm


def validate_key(algorithm, key):
    """
    Validate the key type and length for the selected algorithm.
    Returns the normalized key.
    """

    algorithm = validate_algorithm(algorithm)

    if not isinstance(key, bytes):
        raise ValueError("Key must be provided as bytes.")

    expected_lengths = KEY_LENGTHS[algorithm]

    if len(key) not in expected_lengths:
        expected = " or ".join(
            str(length) for length in expected_lengths
        )

        raise ValueError(
            f"Invalid key length for {algorithm}. "
            f"Expected {expected} bytes, "
            f"received {len(key)} bytes."
        )

    if algorithm == "3DES":
        try:
            key = DES3.adjust_key_parity(key)
        except ValueError as error:
            raise ValueError(
                "Invalid 3DES key: the key is weak or degenerate."
            ) from error

    return key


def validate_plaintext(plaintext):
    """
    Validate plaintext before encryption.
    """

    if not isinstance(plaintext, str):
        raise ValueError("Plaintext must be a string.")


def validate_encrypted_data(encrypted_data):
    """
    Validate the structure of encrypted data.
    """

    if not isinstance(encrypted_data, dict):
        raise ValueError("Encrypted data must be a dictionary.")

    required_fields = {
        "algorithm",
        "mode",
        "padding",
        "iv",
        "ciphertext"
    }

    missing_fields = required_fields - encrypted_data.keys()

    if missing_fields:
        raise ValueError(
            f"Missing encrypted data fields: "
            f"{', '.join(sorted(missing_fields))}"
        )

    algorithm = validate_algorithm(encrypted_data["algorithm"])

    if encrypted_data["mode"] != "CBC":
        raise ValueError("Unsupported encryption mode.")

    if encrypted_data["padding"] != "PKCS7":
        raise ValueError("Unsupported padding method.")

    if not isinstance(encrypted_data["iv"], str):
        raise ValueError("IV must be a Base64 string.")

    if not isinstance(encrypted_data["ciphertext"], str):
        raise ValueError("Ciphertext must be a Base64 string.")

    return algorithm
