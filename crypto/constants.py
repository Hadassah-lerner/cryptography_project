"""
Shared cryptographic constants and configuration values.

Part of the end-of-course cryptography project (used across symmetric
encryption, RSA, and hashing modules). 
Centralizes supported algorithms,
key lengths, block sizes, cipher classes, and RSA parameters.
"""

from Crypto.Cipher import AES, DES, DES3

# Supported symmetric encryption algorithms
SUPPORTED_SYMMETRIC_ALGORITHMS = {"DES", "3DES", "AES"}

# Key lengths in bytes
KEY_LENGTHS = {
    "DES": (8,),
    "3DES": (16, 24),
    "AES": (16, 24, 32),
}

# Block sizes in bytes
BLOCK_SIZES = {
    "DES": 8,
    "3DES": 8,
    "AES": 16,
}

# Cipher classes
CIPHER_CLASSES = {
    "DES": DES,
    "3DES": DES3,
    "AES": AES,
}

# RSA configuration
RSA_ALGORITHM = "RSA"
RSA_PADDING = "OAEP"
RSA_HASH_NAME = "SHA256"
RSA_KEY_SIZE = 2048
