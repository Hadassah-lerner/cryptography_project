
import hashlib

import main


def test_invalid_main_menu_selection(monkeypatch, capsys):
    monkeypatch.setattr(
        "builtins.input",
        lambda _: "9",
    )

    main.main()

    captured = capsys.readouterr()

    assert "Invalid operation selection" in captured.out


def test_invalid_algorithm_selection(monkeypatch, capsys):
    monkeypatch.setattr(
        "builtins.input",
        lambda _: "9",
    )

    main.run_symmetric_encryption()

    captured = capsys.readouterr()

    assert "Invalid algorithm selection" in captured.out


def test_invalid_hex_key(monkeypatch, capsys):
    inputs = iter([
        "3",
        "not-a-hex-key",
    ])

    monkeypatch.setattr(
        "builtins.input",
        lambda _: next(inputs),
    )

    main.run_symmetric_encryption()

    captured = capsys.readouterr()

    assert "Invalid hexadecimal key format" in captured.out


def test_invalid_aes_key_length(monkeypatch, capsys):
    inputs = iter([
        "3",
        "001122",
    ])

    monkeypatch.setattr(
        "builtins.input",
        lambda _: next(inputs),
    )

    main.run_symmetric_encryption()

    captured = capsys.readouterr()

    assert "Invalid key length for AES" in captured.out


def test_round_trip_mismatch(
    monkeypatch,
    tmp_path,
    capsys,
):
    inputs = iter([
        "3",
        "00" * 16,
        "Original text",
    ])

    monkeypatch.setattr(
        "builtins.input",
        lambda _: next(inputs),
    )

    monkeypatch.setattr(
        main,
        "OUTPUT_DIR",
        tmp_path,
    )

    monkeypatch.setattr(
        main,
        "encrypt_data",
        lambda *args, **kwargs: {"encrypted": True},
    )

    monkeypatch.setattr(
        main,
        "decrypt_data",
        lambda *args, **kwargs: "Different text",
    )

    main.run_symmetric_encryption()

    captured = capsys.readouterr()

    assert "Verification: FAILED" in captured.out
    assert "does not match" in captured.out


# Tests for the hashing menu.


def test_hashing_sha2_256(
    monkeypatch,
    tmp_path,
    capsys,
):
    inputs = iter([
        "1",
        "Hello World",
    ])

    monkeypatch.setattr(
        "builtins.input",
        lambda _: next(inputs),
    )

    monkeypatch.setattr(
        main,
        "HASH_OUTPUT_DIR",
        tmp_path,
    )

    main.run_hashing()

    captured = capsys.readouterr()

    expected = hashlib.sha256(
        b"Hello World"
    ).hexdigest()

    output_file = tmp_path / "hash_SHA2-256.txt"

    assert "Hash calculation completed successfully" in captured.out
    assert "Algorithm: SHA2-256" in captured.out
    assert f"Hash: {expected}" in captured.out

    assert output_file.exists()

    saved_content = output_file.read_text(
        encoding="utf-8"
    )

    assert f"Hash: {expected}" in saved_content


def test_hashing_sha1_is_rejected(
    monkeypatch,
    tmp_path,
    capsys,
):
    inputs = iter([
        "3",
        "Hello World",
    ])

    monkeypatch.setattr(
        "builtins.input",
        lambda _: next(inputs),
    )

    monkeypatch.setattr(
        main,
        "HASH_OUTPUT_DIR",
        tmp_path,
    )

    main.run_hashing()

    captured = capsys.readouterr()

    assert "SHA1 is not secure" in captured.out

    assert not (tmp_path / "hash_SHA1.txt").exists()


def test_hashing_invalid_algorithm_selection(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        "builtins.input",
        lambda _: "9",
    )

    main.run_hashing()

    captured = capsys.readouterr()

    assert "Invalid algorithm selection" in captured.out
