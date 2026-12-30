
"""
Certificate Authority (CA) key management.

Provides dedicated paths and functions for generating
and loading the CA RSA key pair.
"""

from pathlib import Path

from crypto.rsa_utils import (
    generate_rsa_keys,
    load_private_key,
    load_public_key,
)


CA_KEYS_DIR = Path("keys") / "ca"

CA_PUBLIC_KEY_PATH = CA_KEYS_DIR / "ca_public.pem"
CA_PRIVATE_KEY_PATH = CA_KEYS_DIR / "ca_private.pem"


def generate_ca_keys(
    public_path=CA_PUBLIC_KEY_PATH,
    private_path=CA_PRIVATE_KEY_PATH,
):
    """Generate and save a dedicated CA RSA key pair."""

    return generate_rsa_keys(
        public_path=public_path,
        private_path=private_path,
    )


def load_ca_public_key(path=CA_PUBLIC_KEY_PATH):
    """Load the CA public key from the specified path."""

    return load_public_key(path)


def load_ca_private_key(path=CA_PRIVATE_KEY_PATH):
    """Load the CA private key from the specified path."""

    return load_private_key(path)
