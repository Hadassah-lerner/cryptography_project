
import pytest

from Crypto.PublicKey import RSA

from crypto.signatures import sign_data, verify_signature


@pytest.fixture
def rsa_keys():
    """Create a temporary RSA key pair for signature tests."""
    private_key = RSA.generate(2048)
    public_key = private_key.publickey()

    return public_key, private_key


def test_sign_and_verify_valid_data(rsa_keys):
    public_key, private_key = rsa_keys

    data = b"Certificate Authority test"

    signature = sign_data(data, private_key)

    assert isinstance(signature, str)
    assert verify_signature(data, signature, public_key) is True


def test_verify_rejects_modified_data(rsa_keys):
    public_key, private_key = rsa_keys

    original_data = b"Original certificate data"
    modified_data = b"Modified certificate data"

    signature = sign_data(original_data, private_key)

    assert verify_signature(
        modified_data,
        signature,
        public_key,
    ) is False


def test_verify_rejects_wrong_public_key(rsa_keys):
    public_key, private_key = rsa_keys

    another_private_key = RSA.generate(2048)
    another_public_key = another_private_key.publickey()

    data = b"Certificate data"

    signature = sign_data(data, private_key)

    assert verify_signature(
        data,
        signature,
        another_public_key,
    ) is False


def test_verify_rejects_invalid_base64_signature(rsa_keys):
    public_key, private_key = rsa_keys

    data = b"Certificate data"

    assert verify_signature(
        data,
        "not-valid-base64!!!",
        public_key,
    ) is False


def test_sign_rejects_non_bytes_data(rsa_keys):
    _, private_key = rsa_keys

    with pytest.raises(ValueError, match="must be bytes"):
        sign_data("Certificate data", private_key)


def test_verify_rejects_non_bytes_data(rsa_keys):
    public_key, _ = rsa_keys

    with pytest.raises(ValueError, match="must be bytes"):
        verify_signature(
            "Certificate data",
            "some-signature",
            public_key,
        )


def test_sign_requires_private_key(rsa_keys):
    public_key, _ = rsa_keys

    with pytest.raises(ValueError, match="private key"):
        sign_data(b"Certificate data", public_key)
def test_sign_rejects_small_rsa_key():
    small_private_key = RSA.generate(1024)

    with pytest.raises(ValueError, match="at least 2048 bits"):
        sign_data(b"Certificate data", small_private_key)


def test_verify_rejects_small_rsa_key():
    small_private_key = RSA.generate(1024)
    small_public_key = small_private_key.publickey()

    with pytest.raises(ValueError, match="at least 2048 bits"):
        verify_signature(
            b"Certificate data",
            "some-signature",
            small_public_key,
        )