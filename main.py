
from pathlib import Path

from crypto import encrypt_data, decrypt_data, hash_data
from crypto.validation import validate_algorithm


OUTPUT_DIR = Path("output")
HASH_OUTPUT_DIR = OUTPUT_DIR / "hashes"


# Supported raw key lengths in bytes.
KEY_LENGTHS = {
    "DES": (8,),
    "3DES": (16, 24),
    "AES": (16, 24, 32),
}


def validate_key_length(algorithm, key):
    """
    Validate the key length for the selected encryption algorithm.

    The function expects a raw cryptographic key, not a password.
    """

    if not isinstance(key, bytes):
        raise TypeError("Encryption key must be bytes.")

    if algorithm not in KEY_LENGTHS:
        raise ValueError(
            f"Unsupported encryption algorithm: {algorithm}"
        )

    allowed_lengths = KEY_LENGTHS[algorithm]

    if len(key) not in allowed_lengths:
        allowed_text = " or ".join(
            str(length) for length in allowed_lengths
        )

        raise ValueError(
            f"Invalid key length for {algorithm}. "
            f"Expected {allowed_text} bytes, "
            f"but received {len(key)} bytes."
        )


def run_symmetric_encryption():
    """
    Run symmetric encryption and decryption.
    """

    print("\n" + "=" * 50)
    print("Symmetric Encryption")
    print("=" * 50)

    print("\nSupported algorithms:")
    print("1. DES")
    print("2. 3DES")
    print("3. AES")

    algorithm_options = {
        "1": "DES",
        "2": "3DES",
        "3": "AES",
    }

    choice = input("\nChoose algorithm (1/2/3): ").strip()

    if choice not in algorithm_options:
        print("\nError: Invalid algorithm selection.")
        return

    try:
        # Validate the selected algorithm.
        algorithm = validate_algorithm(
            algorithm_options[choice]
        )

        # Explain the expected key format.
        print(
            "\nEnter a raw encryption key in hexadecimal format."
        )
        print(
            "A password should not be used directly as a key. "
            "Password-based encryption requires a KDF."
        )

        key_hex = input("\nEncryption key (hex): ").strip()

        # Convert the hexadecimal string to bytes.
        try:
            key = bytes.fromhex(key_hex)

        except ValueError as error:
            raise ValueError(
                "Invalid hexadecimal key format."
            ) from error

        # Validate the key length.
        validate_key_length(algorithm, key)

        # Get the plaintext.
        plaintext = input("\nEnter text to encrypt: ")

        # Create the output directory.
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

        encrypted_file = (
            OUTPUT_DIR / f"encrypted_{algorithm}.json"
        )

        # Encryption.
        print("\nStarting encryption...")

        encrypted_data = encrypt_data(
            algorithm,
            key,
            plaintext,
            output_path=encrypted_file,
        )

        print("\nEncryption completed successfully.")
        print("\nEncrypted data:")
        print(encrypted_data)

        print(f"\nEncrypted data saved to: {encrypted_file}")

        # Decryption.
        # The decrypted text is returned but is not saved automatically.
        print("\nStarting decryption...")

        decrypted_text = decrypt_data(
            algorithm,
            key,
            encrypted_file,
        )

        print("\nDecryption completed successfully.")
        print("\nDecrypted text:")
        print(decrypted_text)

        # Verify the round trip.
        if decrypted_text == plaintext:
            print("\nVerification: SUCCESS")
            print(
                "The decrypted text matches the original text."
            )

        else:
            print("\nVerification: FAILED")
            print(
                "The decrypted text does not match "
                "the original text."
            )

    except (
        ValueError,
        TypeError,
        FileNotFoundError,
        OSError,
    ) as error:

        print(f"\nError: {error}")


def run_hashing():
    """
    Run the hashing operation.
    """

    print("\n" + "=" * 50)
    print("Hashing - Task 3")
    print("=" * 50)

    print("\nSupported algorithms:")
    print("1. SHA2-256")
    print("2. SHA3-256")
    print("3. SHA1 (Not secure - will be rejected)")

    algorithm_options = {
        "1": "SHA2-256",
        "2": "SHA3-256",
        "3": "SHA1",
    }

    choice = input("\nChoose hash algorithm (1/2/3): ").strip()

    if choice not in algorithm_options:
        print("\nError: Invalid algorithm selection.")
        return

    text = input("Enter text to hash: ")

    try:
        algorithm = algorithm_options[choice]

        # Determine the output file path.
        output_file = (
            HASH_OUTPUT_DIR / f"hash_{algorithm}.txt"
        )

        # Calculate the hash and save the result.
        digest = hash_data(
            algorithm,
            text,
            output_path=output_file,
        )

        print("\nHash calculation completed successfully.")
        print(f"Algorithm: {algorithm}")
        print(f"Hash: {digest}")

        print("\nResult saved successfully.")
        print(f"File: {output_file}")

    except (ValueError, TypeError, OSError) as error:
        print(f"\nError: {error}")


def main():
    """
    Display the main project menu.
    """

    print("=" * 50)
    print("Cryptography Project")
    print("=" * 50)

    print("\nMain Menu:")
    print("1. Symmetric Encryption (DES / 3DES / AES)")
    print("2. Hashing (SHA2-256 / SHA3-256 / SHA1)")

    choice = input("\nChoose operation (1/2): ").strip()

    if choice == "1":
        run_symmetric_encryption()

    elif choice == "2":
        run_hashing()

    else:
        print("\nError: Invalid operation selection.")


if __name__ == "__main__":
    main()
