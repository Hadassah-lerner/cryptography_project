import pytest

from crypto import encrypt_data, decrypt_data


TEST_KEYS = {
    "DES": bytes.fromhex("133457799BBCDFF1"),
    "3DES": bytes.fromhex(
        "0123456789ABCDEFFEDCBA98765432100011223344556677"
    ),
    "AES": bytes.fromhex(
        "00112233445566778899AABBCCDDEEFF"
    ),
}

# --------------------------------------------------
# Additional validation tests
# --------------------------------------------------

def test_decrypt_invalid_non_json_string():
    key = TEST_KEYS["AES"]

    with pytest.raises(ValueError, match="neither an existing file"):
        decrypt_data(
            "AES",
            key,
            "this is not JSON and not an existing file",
        )


def test_validate_encrypted_data_requires_mode():
    from crypto.validation import validate_encrypted_data

    encrypted_data = {
        "algorithm": "AES",
        "padding": "PKCS7",
        "iv": "AAAAAAAAAAAAAAAAAAAAAA==",
        "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA==",
    }

    with pytest.raises(ValueError, match="missing fields"):
        validate_encrypted_data(encrypted_data)


def test_validate_encrypted_data_requires_padding():
    from crypto.validation import validate_encrypted_data

    encrypted_data = {
        "algorithm": "AES",
        "mode": "CBC",
        "iv": "AAAAAAAAAAAAAAAAAAAAAA==",
        "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA==",
    }

    with pytest.raises(ValueError, match="missing fields"):
        validate_encrypted_data(encrypted_data)


def test_validate_encrypted_data_rejects_wrong_mode():
    from crypto.validation import validate_encrypted_data

    encrypted_data = {
        "algorithm": "AES",
        "mode": "ECB",
        "padding": "PKCS7",
        "iv": "AAAAAAAAAAAAAAAAAAAAAA==",
        "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA==",
    }

    with pytest.raises(ValueError, match="mode"):
        validate_encrypted_data(encrypted_data)


def test_validate_encrypted_data_rejects_wrong_padding():
    from crypto.validation import validate_encrypted_data

    encrypted_data = {
        "algorithm": "AES",
        "mode": "CBC",
        "padding": "UNKNOWN",
        "iv": "AAAAAAAAAAAAAAAAAAAAAA==",
        "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA==",
    }

    with pytest.raises(ValueError, match="padding"):
        validate_encrypted_data(encrypted_data)


def test_valid_two_key_3des():
    # A valid 16-byte 2-key 3DES key.
    key = bytes.fromhex(
        "0123456789ABCDEFFEDCBA9876543210"
    )

    plaintext = "Valid 2-key 3DES test"

    encrypted_data = encrypt_data(
        "3DES",
        key,
        plaintext,
    )

    decrypted_text = decrypt_data(
        "3DES",
        key,
        encrypted_data,
    )

    assert decrypted_text == plaintext


def test_invalid_degenerate_3des_key():
    # K1 and K2 are identical, so the key degenerates to single DES.
    key = bytes.fromhex(
        "0123456789ABCDEF0123456789ABCDEF"
    )

    with pytest.raises(ValueError):
        encrypt_data(
            "3DES",
            key,
            "Test",
        )
