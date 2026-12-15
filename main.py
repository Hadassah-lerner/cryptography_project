
from pathlib import Path
from crypto import encrypt_data, decrypt_data

OUTPUT_DIR = Path("output")

def main():
    print("=" * 50)
    print("Symmetric Encryption Project")
    print("=" * 50)

    print("\nSupported algorithms:")
    print("1. DES")
    print("2. 3DES")
    print("3. AES")

    algorithm = input("\nChoose algorithm: ").strip().upper()

    try:
        # Convert the hexadecimal key into bytes.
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

        # Create a separate output file for each algorithm.
        encrypted_file = OUTPUT_DIR / f"encrypted_{algorithm}.json"

        # Encryption.
        print("\nStarting encryption...")

        encrypted_data = encrypt_data(
            algorithm,
            key,
            plaintext,
            output_path=encrypted_file
        )

        print("\nEncryption completed successfully.")

        print("\nEncrypted data:")
        print(encrypted_data)

        print(f"\nEncrypted data saved to: {encrypted_file}")

        # Decryption directly from the saved file.
        print("\nStarting decryption...")
        
        # create a separate output file for the decrypted text.
        decrypted_file = OUTPUT_DIR / f"decrypted_{algorithm}.txt"

        decrypted_text = decrypt_data(
            algorithm,
            key,
            encrypted_file,
            output_path=decrypted_file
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

    except (ValueError, FileNotFoundError, OSError) as error:
        print(f"\nError: {error}")


if __name__ == "__main__":
    main()
