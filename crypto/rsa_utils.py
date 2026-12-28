"""
RSA key generation and PEM file management utilities.

Part of the end-of-course cryptography project (RSA stage). 
Handles generating 2048-bit key pairs, 
setting restrictive permissions on private keys, 
and loading/validating public and private PEM files.
"""

from pathlib import Path

from Crypto.PublicKey import RSA

from crypto.constants import RSA_KEY_SIZE


KEYS_DIR = Path("keys")
PUBLIC_KEY_PATH = KEYS_DIR / "public.pem"
PRIVATE_KEY_PATH = KEYS_DIR / "private.pem"


def generate_rsa_keys(
    public_path=PUBLIC_KEY_PATH,
    private_path=PRIVATE_KEY_PATH,
):
    """Generate and save an RSA public/private key pair."""

    public_path = Path(public_path)
    private_path = Path(private_path)

    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.parent.mkdir(parents=True, exist_ok=True)

    key = RSA.generate(RSA_KEY_SIZE)

    private_path.write_bytes(key.export_key())
    public_path.write_bytes(key.publickey().export_key())

    try:
        private_path.chmod(0o600)
    except OSError:
        # Permission changes may not be supported on every platform.
        pass

    return key.publickey(), key


def load_public_key(path=PUBLIC_KEY_PATH):
    """Load an RSA public key from a PEM file."""

    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(f"Public key not found: {path}")

    try:
        key = RSA.import_key(path.read_bytes())
    except (ValueError, IndexError, TypeError) as error:
        raise ValueError("Invalid RSA public key file.") from error

    if (
        not callable(getattr(key, "can_encrypt", None))
        or not key.can_encrypt()
    ):
        raise ValueError("The provided key cannot be used for encryption.")

    return key


def load_private_key(path=PRIVATE_KEY_PATH):
    """Load an RSA private key from a PEM file."""

    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(f"Private key not found: {path}")

    try:
        key = RSA.import_key(path.read_bytes())
    except (ValueError, IndexError, TypeError) as error:
        raise ValueError("Invalid RSA private key file.") from error

    if (
        not callable(getattr(key, "has_private", None))
        or not key.has_private()
    ):
        raise ValueError("The provided key does not contain a private component.")

    return key
