
import hashlib
import os
import tempfile

from pathlib import Path


OUTPUT_DIR = Path("output") / "hashes"


SUPPORTED_HASH_ALGORITHMS = {
    "SHA2-256": hashlib.sha256,
    "SHA3-256": hashlib.sha3_256,
}


def normalize_algorithm(algorithm):
    """
    Normalize a hash algorithm name to a supported format.

    Examples:
        SHA256   -> SHA2-256
        SHA-256  -> SHA2-256
        SHA-3-256 -> SHA3-256
        sha3_256 -> SHA3-256
    """

    if not isinstance(algorithm, str):
        raise TypeError("Algorithm must be a string.")

    normalized = algorithm.strip().upper().replace("_", "-")

    aliases = {
        "SHA256": "SHA2-256",
        "SHA-256": "SHA2-256",
        "SHA2-256": "SHA2-256",

        "SHA3-256": "SHA3-256",
        "SHA-3-256": "SHA3-256",

        "SHA1": "SHA1",
        "SHA-1": "SHA1",
    }

    return aliases.get(normalized, normalized)


def hash_data(algorithm, text, output_path=None):
    """
    Calculate a cryptographic hash for the given text.

    Args:
        algorithm (str): Hash algorithm name.
        text (str): Text to hash.
        output_path (str | Path, optional): Output file path.

    Returns:
        str: Hexadecimal hash digest.

    Raises:
        ValueError: If SHA1 is selected or the algorithm is unsupported.
        TypeError: If the input types are invalid.

    Security notes:
        SHA-256 and SHA3-256 are general-purpose hash algorithms.
        They are not suitable for password storage.
        Use a password-based KDF such as Argon2id or scrypt
        for password hashing.

        A plain hash is also not a message authentication mechanism.
        Use HMAC when message authentication is required.
    """

    # Step 1: Validate the input text.
    if not isinstance(text, str):
        raise TypeError("Text to hash must be a string.")

    # Step 2: Validate and normalize the algorithm.
    algorithm = normalize_algorithm(algorithm)

    # Step 3: Reject SHA1 because it is not secure.
    if algorithm == "SHA1":
        raise ValueError(
            "SHA1 is not secure and must not be used "
            "for cryptographic purposes. "
            "Please use SHA2-256 or SHA3-256 instead."
        )

    # Step 4: Check that the algorithm is supported.
    if algorithm not in SUPPORTED_HASH_ALGORITHMS:
        supported = ", ".join(SUPPORTED_HASH_ALGORITHMS)

        raise ValueError(
            f"Unsupported hash algorithm: {algorithm}. "
            f"Supported algorithms: {supported}"
        )

    # Step 5: Convert the text to bytes using UTF-8.
    text_bytes = text.encode("utf-8")

    # Step 6: Calculate the hash.
    hash_function = SUPPORTED_HASH_ALGORITHMS[algorithm]
    hash_object = hash_function(text_bytes)

    # Step 7: Get the hexadecimal digest.
    digest = hash_object.hexdigest()

    # Step 8: Determine the output file path.
    if output_path is None:
        output_path = OUTPUT_DIR / f"hash_{algorithm}.txt"
    else:
        output_path = Path(output_path)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Step 9: Prepare the output content.
    output_content = (
        f"Algorithm: {algorithm}\n"
        f"Hash: {digest}\n"
    )

    # Step 10: Write to a temporary file in the same directory.
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:

            temporary_path = Path(temporary_file.name)
            temporary_file.write(output_content)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        # Step 11: Atomically replace the destination file.
        os.replace(temporary_path, output_path)

    finally:
        # Remove the temporary file if replacement did not complete.
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()

    # Step 12: Return the hash result.
    return digest
