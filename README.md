
# Cryptography Project

## Overview

This project implements symmetric encryption and asymmetric RSA encryption
using Python and the PyCryptodome library.

## Supported Algorithms

### Symmetric Encryption
- DES
- 3DES
- AES

All symmetric algorithms use CBC mode with:
- A randomly generated IV.
- PKCS7 padding.
- Base64 encoding for storing binary data in JSON.

### Asymmetric Encryption
- RSA with 2048-bit keys.
- OAEP padding.
- SHA-256 hash function.

## Project Structure

```text
cryptography_project/
├── main.py
├── rsa_main.py
├── requirements.txt
├── README.md
├── crypto/
├── tests/
├── keys/
└── output/
```

## Installation

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Running Symmetric Encryption

```bash
python main.py
```

The program supports DES, 3DES and AES.

Encrypted files are saved in the `output/` directory.

## Running RSA Encryption

```bash
python rsa_main.py
```

If RSA keys do not exist, the program generates a new key pair.

The keys are saved in:

- `keys/public.pem`
- `keys/private.pem`

## Running Tests

Run all tests:

```bash
pytest -v
```

## Security Notes

- DES and 3DES are included for educational purposes only.
  They should not be used for new production systems.
- AES is generally preferred for modern symmetric encryption.
- CBC mode does not provide authentication or integrity protection.
  A separate authentication mechanism, such as an HMAC, is required
  to detect ciphertext modification.
- RSA uses OAEP padding with SHA-256.
- With a 2048-bit RSA key and SHA-256, the maximum plaintext size is
  190 bytes.
- The limit is measured in bytes, not characters. UTF-8 text,
  including Hebrew, may use multiple bytes per character.
- The RSA private key must remain secret and must never be committed
  to Git or shared publicly.
- The `keys/` and `output/` directories are excluded by `.gitignore`.
