
from crypto.ca_keys import (
    generate_ca_keys,
    load_ca_private_key,
    load_ca_public_key,
)


def test_generate_ca_keys(tmp_path):
    public_path = tmp_path / "ca_public.pem"
    private_path = tmp_path / "ca_private.pem"

    public_key, private_key = generate_ca_keys(
        public_path=public_path,
        private_path=private_path,
    )

    assert public_key.has_private() is False
    assert private_key.has_private() is True

    assert public_path.is_file()
    assert private_path.is_file()


def test_load_ca_keys(tmp_path):
    public_path = tmp_path / "ca_public.pem"
    private_path = tmp_path / "ca_private.pem"

    generate_ca_keys(
        public_path=public_path,
        private_path=private_path,
    )

    public_key = load_ca_public_key(public_path)
    private_key = load_ca_private_key(private_path)

    assert public_key.has_private() is False
    assert private_key.has_private() is True
    assert public_key.n == private_key.n
