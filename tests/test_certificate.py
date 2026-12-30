import base64
import json

import pytest
from Crypto.PublicKey import RSA

from crypto.certificate import create_certificate, verify_certificate


@pytest.fixture
def certificate_setup(tmp_path):
    """
    Create temporary CA and server keys and a signed server certificate.
    """

    # Generate a temporary CA key pair.
    ca_private_key = RSA.generate(2048)
    ca_public_key = ca_private_key.publickey()

    # Generate a temporary server key pair.
    server_private_key = RSA.generate(2048)
    server_public_key = server_private_key.publickey()

    certificate_path = tmp_path / "server_certificate.json"

    # Create and save a certificate signed by the CA.
    certificate = create_certificate(
        server_name="Test Server",
        server_public_key=server_public_key,
        issuer_name="Test CA",
        ca_private_key=ca_private_key,
        output_path=certificate_path,
    )

    return {
        "certificate": certificate,
        "certificate_path": certificate_path,
        "ca_private_key": ca_private_key,
        "ca_public_key": ca_public_key,
        "server_public_key": server_public_key,
    }


def test_create_certificate(certificate_setup):
    """
    Verify that certificate creation returns all required fields.
    """

    certificate = certificate_setup["certificate"]

    assert certificate["server_name"] == "Test Server"
    assert certificate["issuer_name"] == "Test CA"
    assert "public_key" in certificate
    assert "signature" in certificate

    assert len(certificate) == 4


def test_certificate_is_saved_to_disk(certificate_setup):
    """
    Verify that the certificate is saved as a JSON file.
    """

    certificate_path = certificate_setup["certificate_path"]

    assert certificate_path.is_file()

    saved_certificate = json.loads(
        certificate_path.read_text(encoding="utf-8")
    )

    assert saved_certificate == certificate_setup["certificate"]


def test_verify_valid_certificate(certificate_setup):
    """
    Verify that a valid certificate is accepted by the CA public key.
    """

    certificate = certificate_setup["certificate"]
    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is True


def test_reject_modified_server_name(certificate_setup):
    """
    Verify that changing the server name invalidates the signature.
    """

    certificate = certificate_setup["certificate"].copy()
    certificate["server_name"] = "Fake Server"

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


def test_reject_modified_public_key(certificate_setup):
    """
    Verify that replacing the server public key invalidates the signature.
    """

    certificate = certificate_setup["certificate"].copy()

    another_server_key = RSA.generate(2048).publickey()
    certificate["public_key"] = another_server_key.export_key().decode("utf-8")

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


def test_reject_wrong_ca_public_key(certificate_setup):
    """
    Verify that a certificate signed by another CA is rejected.
    """

    certificate = certificate_setup["certificate"]

    unknown_ca_public_key = RSA.generate(2048).publickey()

    assert verify_certificate(
        certificate,
        unknown_ca_public_key
    ) is False


def test_reject_invalid_signature(certificate_setup):
    """
    Verify that a corrupted digital signature is rejected.
    """

    certificate = certificate_setup["certificate"].copy()

    # Replace the signature with valid Base64 containing incorrect bytes.
    certificate["signature"] = base64.b64encode(
        b"incorrect signature"
    ).decode("ascii")

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


def test_reject_modified_issuer_name(certificate_setup):
    """
    Verify that changing the issuer name invalidates the signature.
    """

    certificate = certificate_setup["certificate"].copy()
    certificate["issuer_name"] = "Unknown CA"

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


def test_reject_extra_certificate_field(certificate_setup):
    """
    Verify that a certificate containing an unexpected field is rejected.
    """

    certificate = certificate_setup["certificate"].copy()
    certificate["extra_field"] = "unexpected value"

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


def test_reject_missing_certificate_field(certificate_setup):
    """
    Verify that a certificate with a missing field is rejected.
    """

    certificate = certificate_setup["certificate"].copy()
    del certificate["issuer_name"]

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


@pytest.mark.parametrize("invalid_input", [None, [], "invalid", 123])
def test_reject_invalid_certificate_input(
    certificate_setup,
    invalid_input,
):
    """
    Verify that non-dictionary certificate inputs are rejected.
    """

    ca_public_key = certificate_setup["ca_public_key"]

    with pytest.raises(ValueError):
        verify_certificate(invalid_input, ca_public_key)


def test_reject_private_server_key_in_certificate(certificate_setup):
    """
    Verify that a certificate cannot contain a private server key.
    """

    certificate = certificate_setup["certificate"].copy()

    server_private_key = RSA.generate(2048)
    certificate["public_key"] = server_private_key.export_key().decode("utf-8")

    ca_public_key = certificate_setup["ca_public_key"]

    assert verify_certificate(certificate, ca_public_key) is False


def test_reload_certificate_from_disk(certificate_setup):
    """
    Verify that a certificate loaded from disk can be validated.
    """

    certificate_path = certificate_setup["certificate_path"]
    ca_public_key = certificate_setup["ca_public_key"]

    # Load the certificate from the saved JSON file.
    with certificate_path.open("r", encoding="utf-8") as file:
        loaded_certificate = json.load(file)

    assert verify_certificate(
        loaded_certificate,
        ca_public_key
    ) is True