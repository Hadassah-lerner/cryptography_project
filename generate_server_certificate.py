from pathlib import Path

from crypto.ca_keys import (
    load_ca_private_key,
    load_ca_public_key,
)
from crypto.server_keys import load_server_public_key
from crypto.certificate import (
    create_certificate,
    verify_certificate,
)
from crypto.client_verification import get_verified_server_public_key


# Certificate output location
CERTIFICATE_DIR = Path("certificates")
CERTIFICATE_PATH = CERTIFICATE_DIR / "server_certificate.json"

SERVER_NAME = "Course Server"
CA_NAME = "Course CA"


def main():
    print("=" * 60)
    print("SERVER CERTIFICATE GENERATION AND VERIFICATION")
    print("=" * 60)

    # Create the output directory if it does not exist.
    CERTIFICATE_DIR.mkdir(parents=True, exist_ok=True)

    # Step 1: Load the existing server public key.
    print("\n[1] Loading server public key...")
    server_public_key = load_server_public_key()
    print("Server public key loaded successfully.")

    # Step 2: Load the existing CA private key.
    print("\n[2] Loading CA private key...")
    ca_private_key = load_ca_private_key()
    print("CA private key loaded successfully.")

    # Step 3: Create and sign the server certificate.
    print("\n[3] Creating and signing server certificate...")

    certificate = create_certificate(
        server_name=SERVER_NAME,
        server_public_key=server_public_key,
        issuer_name=CA_NAME,
        ca_private_key=ca_private_key,
        output_path=CERTIFICATE_PATH,
    )

    print("Certificate created successfully.")
    print(f"Certificate saved to: {CERTIFICATE_PATH}")

    # Step 4: Load the trusted CA public key.
    print("\n[4] Loading trusted CA public key...")
    ca_public_key = load_ca_public_key()
    print("CA public key loaded successfully.")

    # Step 5: Verify the certificate signature.
    print("\n[5] Verifying certificate signature...")

    is_valid = verify_certificate(
        certificate,
        ca_public_key,
    )

    if not is_valid:
        raise RuntimeError("Certificate verification failed.")

    print("Certificate signature is VALID.")

    # Step 6: Verify the certificate through the client-side function.
    print("\n[6] Testing client-side certificate verification...")

    verified_server_key = get_verified_server_public_key(
        CERTIFICATE_PATH,
        ca_public_key,
    )

    print("Client successfully verified the server certificate.")

    # Step 7: Confirm that the returned key is the expected server key.
    if verified_server_key.export_key() != server_public_key.export_key():
        raise RuntimeError(
            "The verified server public key does not match the original key."
        )

    print("Verified server public key matches the original server key.")

    print("\n" + "=" * 60)
    print("ALL CERTIFICATE CHECKS PASSED SUCCESSFULLY")
    print("=" * 60)


if __name__ == "__main__":
    main()