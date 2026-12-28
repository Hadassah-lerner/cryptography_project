"""
Package initialization for the crypto module.

Part of the end-of-course cryptography project (covers symmetric encryption,
RSA encryption, and Task 3 hashing).
Exposes the public API for encrypting,
decrypting, managing RSA keys, and hashing data across project stages.
"""

from crypto.encryption import encrypt_data
from crypto.decryption import decrypt_data

from crypto.rsa_encryption import encrypt_rsa
from crypto.rsa_decryption import decrypt_rsa

from crypto.rsa_utils import (
    generate_rsa_keys,
    load_public_key,
    load_private_key,
)

from .hash_utils import hash_data


__all__ = [
    "encrypt_data",
    "decrypt_data",
    "encrypt_rsa",
    "decrypt_rsa",
    "generate_rsa_keys",
    "load_public_key",
    "load_private_key",
    "hash_data",
]
