"""
Cryptographic hashing utilities (SHA2-256 and SHA3-256).

Part of the end-of-course cryptography project (Task 3). 
Normalizes and validates hash algorithms, rejects insecure SHA-1, 
computes digests for bytes and UTF-8 text, and atomically writes results to disk.
"""

import hashlib
import os
import tempfile
from pathlib import Path


# Default directory for hash result files.
OUTPUT_DIR = Path("output") / "hashes"


# Canonical algorithm names.
SHA2_256 = "SHA2-256"
SHA3_256 = "SHA3-256"
SHA1 = "SHA1"


# Supported hash algorithms.
SUPPORTED_HASH_ALGORITHMS = {
    SHA2_256: hashlib.sha256,
    SHA3_256: hashlib.sha3_256,
}


# Alternative names accepted for each algorithm.
ALGORITHM_ALIASES = {
    "SHA256": SHA2_256,
    "SHA-256": SHA2_256,
    "SHA2-256": SHA2_256,
    "SHA3-256": SHA3_256,
    "SHA-3-256": SHA3_256,
    "SHA1": SHA1,
    "SHA-1": SHA1,
}


def normalize_algorithm(algorithm):
    """
    Normalize a hash algorithm name.

    Examples:
        SHA256    -> SHA2-256
        SHA-256   -> SHA2-256
        SHA-3-256 -> SHA3-256
        sha3_256  -> SHA3-256
        SHA-1     -> SHA1
    """

    if not isinstance(algorithm, str):
        raise TypeError("Algorithm must be a string.")

    normalized = algorithm.strip().upper().replace("_", "-")

    return ALGORITHM_ALIASES.get(normalized, normalized)


def validate_hash_algorithm(algorithm):
    """
    Validate a hash algorithm and return its canonical name.

    SHA1 is explicitly rejected because it is not secure.
    """

    algorithm = normalize_algorithm(algorithm)

    if algorithm == SHA1:
        raise ValueError(
            "SHA1 is not secure and must not be used "
            "for cryptographic purposes. "
            "Please use SHA2-256 or SHA3-256 instead."
        )

    if algorithm not in SUPPORTED_HASH_ALGORITHMS:
        supported = ", ".join(SUPPORTED_HASH_ALGORITHMS)

        raise ValueError(
            f"Unsupported hash algorithm: {algorithm}. "
            f"Supported algorithms: {supported}"
        )

    return algorithm


def hash_bytes(algorithm, data):
    """
    Calculate a hash for binary data.

    Args:
        algorithm (str): Hash algorithm name.
        data (bytes): Binary data to hash.

    Returns:
        str: Hexadecimal hash digest.

    Raises:
        TypeError: If the input types are invalid.
        ValueError: If the algorithm is unsupported or SHA1 is selected.
    """

    if not isinstance(data, bytes):
        raise TypeError("Data to hash must be bytes.")

    algorithm = validate_hash_algorithm(algorithm)

    hash_function = SUPPORTED_HASH_ALGORITHMS[algorithm]

    return hash_function(data).hexdigest()


def hash_data(algorithm, text, output_path=None):
    """
    Calculate a cryptographic hash for the given text.

    The text is encoded using UTF-8 before hashing.

    Args:
        algorithm (str): Hash algorithm name.
        text (str): Text to hash.
        output_path (str | Path, optional): Output file path.

    Returns:
        str: Hexadecimal hash digest.

    Raises:
        ValueError: If SHA1 is selected or the algorithm is unsupported.
        TypeError: If the input types are invalid.
        OSError: If the result cannot be saved.

    Security notes:
        SHA2-256 and SHA3-256 are general-purpose hash algorithms.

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
    algorithm = validate_hash_algorithm(algorithm)

    # Step 3: Convert the text to bytes using UTF-8.
    text_bytes = text.encode("utf-8")

    # Step 4: Calculate the hash using the shared function.
    digest = hash_bytes(algorithm, text_bytes)

    # Step 5: Determine the output file path.
    if output_path is None:
        output_path = OUTPUT_DIR / f"hash_{algorithm}.txt"
    else:
        output_path = Path(output_path)

    # Step 6: Create the output directory if necessary.
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Step 7: Prepare the output content.
    output_content = (
        f"Algorithm: {algorithm}\n"
        f"Hash: {digest}\n"
    )

    # Step 8: Write to a temporary file in the same directory.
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

        # Step 9: Atomically replace the destination file.
        os.replace(temporary_path, output_path)

    finally:
        # Remove the temporary file if replacement did not complete.
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()

    # Step 10: Return the hash result.
    return digest
