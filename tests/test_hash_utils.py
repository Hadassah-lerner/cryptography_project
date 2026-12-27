
import hashlib

import pytest

import crypto.hash_utils as hash_utils
from crypto.hash_utils import (
    hash_bytes,
    hash_data,
    normalize_algorithm,
)


def test_sha2_256_hash(tmp_path):
    text = "Hello World"

    output_file = tmp_path / "sha2.txt"

    result = hash_data(
        "SHA2-256",
        text,
        output_path=output_file,
    )

    expected = hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()

    assert result == expected


def test_sha3_256_hash(tmp_path):
    text = "Hello World"

    output_file = tmp_path / "sha3.txt"

    result = hash_data(
        "SHA3-256",
        text,
        output_path=output_file,
    )

    expected = hashlib.sha3_256(
        text.encode("utf-8")
    ).hexdigest()

    assert result == expected


def test_same_text_produces_same_hash(tmp_path):
    text = "Cryptography"

    result1 = hash_data(
        "SHA2-256",
        text,
        tmp_path / "first.txt",
    )

    result2 = hash_data(
        "SHA2-256",
        text,
        tmp_path / "second.txt",
    )

    assert result1 == result2


def test_different_text_produces_different_hash(tmp_path):
    result1 = hash_data(
        "SHA2-256",
        "Hello",
        tmp_path / "first.txt",
    )

    result2 = hash_data(
        "SHA2-256",
        "Hello!",
        tmp_path / "second.txt",
    )

    assert result1 != result2


def test_hebrew_text(tmp_path):
    text = "שלום עולם"

    result = hash_data(
        "SHA2-256",
        text,
        tmp_path / "hebrew.txt",
    )

    expected = hashlib.sha256(
        text.encode("utf-8")
    ).hexdigest()

    assert result == expected


def test_sha1_is_rejected():
    with pytest.raises(ValueError, match="SHA1 is not secure"):
        hash_data("SHA1", "Hello World")


def test_sha1_alias_is_rejected():
    with pytest.raises(ValueError, match="SHA1 is not secure"):
        hash_data("SHA-1", "Hello World")


def test_unsupported_algorithm(tmp_path):
    with pytest.raises(
        ValueError,
        match="Unsupported hash algorithm",
    ):
        hash_data(
            "MD5",
            "Hello World",
            tmp_path / "unsupported.txt",
        )


def test_non_string_text(tmp_path):
    with pytest.raises(
        TypeError,
        match="Text to hash must be a string",
    ):
        hash_data(
            "SHA2-256",
            12345,
            tmp_path / "invalid.txt",
        )


def test_non_string_algorithm():
    with pytest.raises(
        TypeError,
        match="Algorithm must be a string",
    ):
        hash_data(123, "Hello World")


def test_hash_result_is_saved(tmp_path):
    output_file = tmp_path / "result.txt"

    result = hash_data(
        "SHA2-256",
        "Hello World",
        output_path=output_file,
    )

    assert output_file.exists()

    saved_content = output_file.read_text(
        encoding="utf-8"
    )

    assert "Algorithm: SHA2-256" in saved_content
    assert f"Hash: {result}" in saved_content


def test_algorithm_alias(tmp_path):
    result1 = hash_data(
        "SHA256",
        "Hello World",
        tmp_path / "first.txt",
    )

    result2 = hash_data(
        "SHA2-256",
        "Hello World",
        tmp_path / "second.txt",
    )

    assert result1 == result2


def test_empty_text(tmp_path):
    result = hash_data(
        "SHA2-256",
        "",
        tmp_path / "empty.txt",
    )

    expected = hashlib.sha256(b"").hexdigest()

    assert result == expected


def test_sha3_result_is_saved(tmp_path):
    output_file = tmp_path / "sha3_result.txt"

    result = hash_data(
        "SHA3-256",
        "Hello World",
        output_file,
    )

    saved_content = output_file.read_text(
        encoding="utf-8"
    )

    assert "Algorithm: SHA3-256" in saved_content
    assert f"Hash: {result}" in saved_content


def test_default_output_path(tmp_path, monkeypatch):
    monkeypatch.setattr(
        hash_utils,
        "OUTPUT_DIR",
        tmp_path,
    )

    result = hash_data(
        "SHA2-256",
        "Default output test",
    )

    output_file = tmp_path / "hash_SHA2-256.txt"

    assert output_file.exists()

    saved_content = output_file.read_text(
        encoding="utf-8"
    )

    assert "Algorithm: SHA2-256" in saved_content
    assert f"Hash: {result}" in saved_content


def test_sha3_name_with_hyphen():
    assert normalize_algorithm("SHA-3-256") == "SHA3-256"


def test_sha3_name_with_underscore():
    assert normalize_algorithm("sha3_256") == "SHA3-256"


def test_sha3_aliases_produce_same_hash(tmp_path):
    result1 = hash_data(
        "SHA-3-256",
        "Hello World",
        tmp_path / "first.txt",
    )

    result2 = hash_data(
        "sha3_256",
        "Hello World",
        tmp_path / "second.txt",
    )

    assert result1 == result2


# Tests for hash_bytes.


def test_hash_bytes_sha2_256():
    data = b"Hello World"

    result = hash_bytes("SHA2-256", data)

    expected = hashlib.sha256(data).hexdigest()

    assert result == expected


def test_hash_bytes_sha3_256():
    data = b"Hello World"

    result = hash_bytes("SHA3-256", data)

    expected = hashlib.sha3_256(data).hexdigest()

    assert result == expected


def test_hash_bytes_sha1_is_rejected():
    with pytest.raises(ValueError, match="SHA1 is not secure"):
        hash_bytes("SHA1", b"Hello World")


def test_hash_bytes_unsupported_algorithm():
    with pytest.raises(
        ValueError,
        match="Unsupported hash algorithm",
    ):
        hash_bytes("MD5", b"Hello World")


def test_hash_bytes_requires_bytes():
    with pytest.raises(
        TypeError,
        match="Data to hash must be bytes",
    ):
        hash_bytes("SHA2-256", "Hello World")


def test_hash_bytes_non_string_algorithm():
    with pytest.raises(
        TypeError,
        match="Algorithm must be a string",
    ):
        hash_bytes(123, b"Hello World")


def test_hash_bytes_empty_data():
    result = hash_bytes("SHA2-256", b"")

    expected = hashlib.sha256(b"").hexdigest()

    assert result == expected
