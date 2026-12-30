
"""
Server RSA key management.

Provides dedicated paths and functions for generating
and loading the server RSA key pair.
"""

from pathlib import Path

from crypto.rsa_utils import (
    generate_rsa_keys,
    load_private_key,
    load_public_key,
)


SERVER_KEYS_DIR = Path("keys") / "server"

SERVER_PUBLIC_KEY_PATH = SERVER_KEYS_DIR / "server_public.pem"
SERVER_PRIVATE_KEY_PATH = SERVER_KEYS_DIR / "server_private.pem"


def generate_server_keys(
    public_path=SERVER_PUBLIC_KEY_PATH,
    private_path=SERVER_PRIVATE_KEY_PATH,
):
    """Generate and save a dedicated server RSA key pair."""

    return generate_rsa_keys(
        public_path=public_path,
        private_path=private_path,
    )


def load_server_public_key(path=SERVER_PUBLIC_KEY_PATH):
    """Load the server public key from the specified path."""

    return load_public_key(path)


def load_server_private_key(path=SERVER_PRIVATE_KEY_PATH):
    """Load the server private key from the specified path."""

    return load_private_key(path)
