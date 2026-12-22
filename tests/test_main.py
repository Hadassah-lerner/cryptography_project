
import main


def test_invalid_main_menu_selection(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: "9")

    main.main()

    captured = capsys.readouterr()

    assert "Invalid operation selection" in captured.out


def test_invalid_algorithm_selection(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _: "9")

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


def test_round_trip_mismatch(monkeypatch, tmp_path, capsys):
    inputs = iter([
        "3",
        "00" * 16,
        "Original text",
    ])

    monkeypatch.setattr(
        "builtins.input",
        lambda _: next(inputs),
    )

    monkeypatch.setattr(main, "OUTPUT_DIR", tmp_path)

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
