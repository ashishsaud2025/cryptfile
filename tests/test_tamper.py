import pytest

from cryptfile import cli, crypto, fileformat

PASSPHRASE = b"a reasonably strong test passphrase"


def _encrypt(tmp_path, data: bytes, chunk_size: int = 16) -> "Path":
    input_path = tmp_path / "plain.bin"
    encrypted_path = tmp_path / "plain.bin.enc"
    input_path.write_bytes(data)
    cli.encrypt_file(
        str(input_path), str(encrypted_path), PASSPHRASE,
        iterations=310_000, chunk_size=chunk_size,
    )
    return encrypted_path


def test_flipped_ciphertext_byte_is_detected(tmp_path):
    data = b"x" * 100  # spans several 16-byte chunks
    encrypted_path = _encrypt(tmp_path, data, chunk_size=16)
    decrypted_path = tmp_path / "out.bin"

    raw = bytearray(encrypted_path.read_bytes())
    # Flip a byte well inside the encrypted body, past the header.
    tamper_offset = len(raw) - 5
    raw[tamper_offset] ^= 0xFF
    encrypted_path.write_bytes(bytes(raw))

    with pytest.raises(crypto.DecryptionError):
        cli.decrypt_file(str(encrypted_path), str(decrypted_path), PASSPHRASE)

    # A tampered decrypt must not leave plaintext output on disk.
    assert not decrypted_path.exists()


def test_truncated_file_is_detected(tmp_path):
    data = b"y" * 100
    encrypted_path = _encrypt(tmp_path, data, chunk_size=16)
    decrypted_path = tmp_path / "out.bin"

    raw = encrypted_path.read_bytes()
    truncated = raw[: len(raw) - 20]  # drop the final chunk
    encrypted_path.write_bytes(truncated)

    with pytest.raises((crypto.DecryptionError, fileformat.FormatError)):
        cli.decrypt_file(str(encrypted_path), str(decrypted_path), PASSPHRASE)

    assert not decrypted_path.exists()


def test_flipped_is_last_flag_is_detected(tmp_path):
    """The plaintext is_last framing byte is only a hint; flipping it
    must still be caught by GCM authentication since is_last is part
    of the AAD."""
    data = b"z" * 100
    encrypted_path = _encrypt(tmp_path, data, chunk_size=16)
    decrypted_path = tmp_path / "out.bin"

    with open(encrypted_path, "rb") as f:
        header_len = len(fileformat.MAGIC) + 1 + fileformat._HEADER_STRUCT.size
    raw = bytearray(encrypted_path.read_bytes())
    # First chunk's is_last byte sits immediately after the header.
    raw[header_len] ^= 0x01
    encrypted_path.write_bytes(bytes(raw))

    with pytest.raises(crypto.DecryptionError):
        cli.decrypt_file(str(encrypted_path), str(decrypted_path), PASSPHRASE)


def test_bad_magic_is_rejected(tmp_path):
    encrypted_path = _encrypt(tmp_path, b"data")
    decrypted_path = tmp_path / "out.bin"

    raw = bytearray(encrypted_path.read_bytes())
    raw[0:8] = b"NOTVALID"
    encrypted_path.write_bytes(bytes(raw))

    with pytest.raises(fileformat.FormatError):
        cli.decrypt_file(str(encrypted_path), str(decrypted_path), PASSPHRASE)
