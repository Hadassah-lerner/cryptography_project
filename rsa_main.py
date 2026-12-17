
from pathlib import Path

from crypto import (
    encrypt_rsa,
    decrypt_rsa,
    generate_rsa_keys,
    load_public_key,
    load_private_key,
)


OUTPUT_DIR = Path("output")
KEYS_DIR = Path("keys")

PUBLIC_KEY_PATH = KEYS_DIR / "public.pem"
PRIVATE_KEY_PATH = KEYS_DIR / "private.pem"

ENCRYPTED_FILE = OUTPUT_DIR / "rsa_encrypted.json"
DECRYPTED_FILE = OUTPUT_DIR / "rsa_decrypted.txt"


def main():
    print("=" * 50)
    print("RSA Encryption Project")
    print("=" * 50)

    try:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

        # Generate keys if they do not exist.
        if not PUBLIC_KEY_PATH.is_file() or not PRIVATE_KEY_PATH.is_file():
            print("\nGenerating RSA key pair...")

            generate_rsa_keys(
                PUBLIC_KEY_PATH,
                PRIVATE_KEY_PATH,
            )

        public_key = load_public_key(PUBLIC_KEY_PATH)
        private_key = load_private_key(PRIVATE_KEY_PATH)

        plaintext = input("\nEnter text to encrypt: ")

        # Encryption
        encrypted_data = encrypt_rsa(
            plaintext,
            public_key,
            output_path=ENCRYPTED_FILE,
        )

        print("\nEncryption completed successfully.")
        print(f"Encrypted data saved to: {ENCRYPTED_FILE}")

        # Decryption
        decrypted_text = decrypt_rsa(
            ENCRYPTED_FILE,
            private_key,
            output_path=DECRYPTED_FILE,
        )

        print("\nDecryption completed successfully.")
        print(f"Decrypted text saved to: {DECRYPTED_FILE}")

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
