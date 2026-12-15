
import json

import pytest

from crypto import encrypt_data, decrypt_data
from crypto.storage import (
    save_encrypted_data,
    load_encrypted_data,
)


TEST_KEYS = {
    "DES": bytes.fromhex("133457799BBCDFF1"),

    "3DES": bytes.fromhex(
        "0123456789ABCDEFFEDCBA98765432100011223344556677"
    ),

    "AES": bytes.fromhex(
        "00112233445566778899AABBCCDDEEFF"
    ),
}


TEST_PLAINTEXT = (
    "Hello! This is a cryptography encryption test. "
    "Encryption and decryption should work correctly."
)


# --------------------------------------------------
# Round-trip tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "algorithm",
    ["DES", "3DES", "AES"]
)
def test_encrypt_decrypt_round_trip(algorithm):
    key = TEST_KEYS[algorithm]

    encrypted_data = encrypt_data(
        algorithm,
        key,
        TEST_PLAINTEXT
    )

    decrypted_text = decrypt_data(
        algorithm,
        key,
        encrypted_data
    )

    assert decrypted_text == TEST_PLAINTEXT


# --------------------------------------------------
# Encryption structure tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "algorithm",
    ["DES", "3DES", "AES"]
)
def test_encrypted_data_structure(algorithm):
    key = TEST_KEYS[algorithm]

    encrypted_data = encrypt_data(
        algorithm,
        key,
        TEST_PLAINTEXT
    )

    assert encrypted_data["algorithm"] == algorithm
    assert encrypted_data["mode"] == "CBC"
    assert encrypted_data["padding"] == "PKCS7"
    assert "iv" in encrypted_data
    assert "ciphertext" in encrypted_data


def test_encryption_uses_random_iv():
    key = TEST_KEYS["AES"]

    encrypted_data_1 = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    encrypted_data_2 = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    assert encrypted_data_1["iv"] != encrypted_data_2["iv"]


# --------------------------------------------------
# Input validation tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "algorithm,key",
    [
        ("DES", b"1234567"),
        ("3DES", b"12345678"),
        ("AES", b"123456789012345"),
    ]
)
def test_invalid_key_length(algorithm, key):
    with pytest.raises(ValueError):
        encrypt_data(algorithm, key, TEST_PLAINTEXT)


def test_unsupported_algorithm():
    with pytest.raises(ValueError):
        encrypt_data(
            "RSA",
            TEST_KEYS["AES"],
            TEST_PLAINTEXT
        )


def test_invalid_key_type():
    with pytest.raises(ValueError):
        encrypt_data(
            "AES",
            "00112233445566778899AABBCCDDEEFF",
            TEST_PLAINTEXT
        )


def test_empty_plaintext():
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        ""
    )

    decrypted_text = decrypt_data(
        "AES",
        key,
        encrypted_data
    )

    assert decrypted_text == ""


def test_hebrew_plaintext():
    key = TEST_KEYS["AES"]
    plaintext = "שלום, זהו טקסט לבדיקה!"

    encrypted_data = encrypt_data(
        "AES",
        key,
        plaintext
    )

    decrypted_text = decrypt_data(
        "AES",
        key,
        encrypted_data
    )

    assert decrypted_text == plaintext


# --------------------------------------------------
# File storage tests
# --------------------------------------------------

def test_save_and_load_encrypted_data(tmp_path):
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    file_path = tmp_path / "encrypted.json"

    save_encrypted_data(file_path, encrypted_data)

    loaded_data = load_encrypted_data(file_path)

    assert loaded_data == encrypted_data


def test_decrypt_from_file(tmp_path):
    key = TEST_KEYS["AES"]

    file_path = tmp_path / "encrypted.json"

    encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT,
        output_path=file_path
    )

    decrypted_text = decrypt_data(
        "AES",
        key,
        file_path
    )

    assert decrypted_text == TEST_PLAINTEXT


def test_decrypt_from_string_file_path(tmp_path):
    key = TEST_KEYS["AES"]

    file_path = tmp_path / "encrypted.json"

    encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT,
        output_path=file_path
    )

    decrypted_text = decrypt_data(
        "AES",
        key,
        str(file_path)
    )

    assert decrypted_text == TEST_PLAINTEXT


def test_save_decrypted_plaintext(tmp_path):
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    output_file = tmp_path / "decrypted.txt"

    decrypted_text = decrypt_data(
        "AES",
        key,
        encrypted_data,
        output_path=output_file
    )

    assert decrypted_text == TEST_PLAINTEXT
    assert output_file.read_text(encoding="utf-8") == TEST_PLAINTEXT


# --------------------------------------------------
# JSON input tests
# --------------------------------------------------

def test_decrypt_from_json_string():
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    encrypted_json = json.dumps(encrypted_data)

    decrypted_text = decrypt_data(
        "AES",
        key,
        encrypted_json
    )

    assert decrypted_text == TEST_PLAINTEXT


def test_decrypt_from_dictionary():
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    decrypted_text = decrypt_data(
        "AES",
        key,
        encrypted_data
    )

    assert decrypted_text == TEST_PLAINTEXT


# --------------------------------------------------
# Decryption validation tests
# --------------------------------------------------

def test_algorithm_mismatch():
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    with pytest.raises(ValueError):
        decrypt_data(
            "DES",
            TEST_KEYS["DES"],
            encrypted_data
        )


def test_missing_encrypted_data_field():
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    del encrypted_data["ciphertext"]

    with pytest.raises(ValueError):
        decrypt_data(
            "AES",
            key,
            encrypted_data
        )


def test_wrong_key_does_not_recover_original_plaintext():
    key = TEST_KEYS["AES"]
    wrong_key = bytes.fromhex(
        "FFEEDDCCBBAA99887766554433221100"
    )

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    try:
        decrypted_text = decrypt_data(
            "AES",
            wrong_key,
            encrypted_data
        )

        assert decrypted_text != TEST_PLAINTEXT

    except ValueError:
        # CBC decryption may fail during padding or text decoding.
        pass


def test_invalid_base64():
    key = TEST_KEYS["AES"]

    encrypted_data = encrypt_data(
        "AES",
        key,
        TEST_PLAINTEXT
    )

    encrypted_data["iv"] = "!!!"

    with pytest.raises(ValueError):
        decrypt_data(
            "AES",
            key,
            encrypted_data
        )
