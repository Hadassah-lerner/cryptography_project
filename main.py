
from pathlib import Path

from crypto import encrypt_data, decrypt_data
from crypto.validation import validate_algorithm


OUTPUT_DIR = Path("output")


def main():
    print("=" * 50)
    print("Symmetric Encryption Project")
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
        # Validate the selected algorithm before requesting more input.
        algorithm = validate_algorithm(algorithm_options[choice])

        key_hex = input(
            "Enter encryption key in hexadecimal format: "
        ).strip()

        try:
            key = bytes.fromhex(key_hex)
        except ValueError as error:
            raise ValueError(
                "Invalid hexadecimal key format."
            ) from error

        plaintext = input("\nEnter text to encrypt: ")

        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

        encrypted_file = OUTPUT_DIR / f"encrypted_{algorithm}.json"
        decrypted_file = OUTPUT_DIR / f"decrypted_{algorithm}.txt"

        # Encryption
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

        # Decryption
        print("\nStarting decryption...")

        decrypted_text = decrypt_data(
            algorithm,
            key,
            encrypted_file,
            output_path=decrypted_file,
        )

        print("\nDecryption completed successfully.")
        print("\nDecrypted text:")
        print(decrypted_text)
        print(f"\nDecrypted text saved to: {decrypted_file}")

        # Verify the round trip.
        if decrypted_text == plaintext:
            print("\nVerification: SUCCESS")
            print("The decrypted text matches the original text.")
        else:
            print("\nVerification: FAILED")
            print("The decrypted text does not match the original text.")

    except (ValueError, FileNotFoundError, OSError) as error:
        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
