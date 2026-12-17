import pytest

# --------------------------------------------------
# Additional input validation tests
# --------------------------------------------------

def test_rsa_rejects_invalid_non_json_string():
    from crypto import decrypt_rsa
    from Crypto.PublicKey import RSA

    private_key = RSA.generate(2048)

    with pytest.raises(ValueError, match="neither an existing file"):
        decrypt_rsa(
            "this is not JSON and not an existing file",
            private_key,
        )
