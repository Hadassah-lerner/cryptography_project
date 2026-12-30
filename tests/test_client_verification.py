import json

import pytest
from Crypto.PublicKey import RSA

from crypto.certificate import create_certificate
from crypto.client_verification import (
    load_server_certificate,
    get_verified_server_public_key,
)


@pytest.fixture
def certificate_setup(tmp_path):
    # Generate separate CA and server key pairs.
    ca_private_key = RSA.generate(2048)
    ca_public_key = ca_private_key.publickey()

    server_private_key = RSA.generate(2048)
    server_public_key = server_private_key.publickey()

    certificate_path = tmp_path / "server_certificate.json"

    # Create a certificate signed by the CA.
    create_certificate(
        server_name="Test Server",
        server_public_key=server_public_key,
        issuer_name="Test CA",
        ca_private_key=ca_private_key,
        output_path=certificate_path,
    )

    return certificate_path, ca_public_key, server_public_key


def test_load_server_certificate(certificate_setup):
    certificate_path, _, _ = certificate_setup

    certificate = load_server_certificate(certificate_path)

    assert certificate["server_name"] == "Test Server"
    assert certificate["issuer_name"] == "Test CA"
    assert "public_key" in certificate
    assert "signature" in certificate


def test_verify_valid_certificate(certificate_setup):
    certificate_path, ca_public_key, expected_server_key = certificate_setup

    verified_key = get_verified_server_public_key(
        certificate_path,
        ca_public_key,
    )

    assert verified_key.public_key().export_key() == (
        expected_server_key.export_key()
    )


def test_reject_modified_certificate(certificate_setup):
    certificate_path, ca_public_key, _ = certificate_setup

    with certificate_path.open("r", encoding="utf-8") as file:
        certificate = json.load(file)

    # Modify a signed field without creating a new signature.
    certificate["server_name"] = "Fake Server"

    with certificate_path.open("w", encoding="utf-8") as file:
        json.dump(certificate, file)

    with pytest.raises(ValueError, match="verification failed"):
        get_verified_server_public_key(
            certificate_path,
            ca_public_key,
        )


def test_reject_certificate_signed_by_unknown_ca(
    certificate_setup,
    tmp_path,
):
    certificate_path, _, _ = certificate_setup

    # Create a different CA key pair.
    unknown_ca_public_key = RSA.generate(2048).publickey()

    with pytest.raises(ValueError, match="verification failed"):
        get_verified_server_public_key(
            certificate_path,
            unknown_ca_public_key,
        )


def test_reject_missing_certificate(tmp_path):
    missing_path = tmp_path / "missing_certificate.json"

    with pytest.raises(FileNotFoundError):
        load_server_certificate(missing_path)


def test_reject_invalid_json(tmp_path):
    certificate_path = tmp_path / "invalid_certificate.json"
    certificate_path.write_text(
        "{ this is not valid JSON }",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Failed to read"):
        load_server_certificate(certificate_path)