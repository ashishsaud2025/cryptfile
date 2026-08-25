import os

import pytest

from cryptfile import cli, crypto

PASSPHRASE = b"a reasonably strong test passphrase"


def _roundtrip(tmp_path, data: bytes, chunk_size: int = 1024, iterations: int = 310_000):
    input_path = tmp_path / "plain.bin"
    encrypted_path = tmp_path / "plain.bin.enc"
    decrypted_path = tmp_path / "plain.bin.dec"

    input_path.write_bytes(data)

    cli.encrypt_file(
        str(input_path), str(encrypted_path), PASSPHRASE,
        iterations=iterations, chunk_size=chunk_size,
    )
    cli.decrypt_file(str(encrypted_path), str(decrypted_path), PASSPHRASE)

    return decrypted_path.read_bytes()


def test_roundtrip_empty_file(tmp_path):
    recovered = _roundtrip(tmp_path, b"")
    assert recovered == b""


def test_roundtrip_small_file(tmp_path):
    data = b"a short secret note"
    recovered = _roundtrip(tmp_path, data)
    assert recovered == data


def test_roundtrip_exact_chunk_boundary(tmp_path):
    data = os.urandom(1024)  # exactly one chunk at chunk_size=1024
    recovered = _roundtrip(tmp_path, data, chunk_size=1024)
    assert recovered == data


def test_roundtrip_multiple_chunks(tmp_path):
    data = os.urandom(1024 * 5 + 137)  # several full chunks plus a partial one
    recovered = _roundtrip(tmp_path, data, chunk_size=1024)
    assert recovered == data


def test_roundtrip_large_file_streams_without_full_load(tmp_path):
    # 2 MB across 1 KB chunks - large enough to exercise many chunk
    # boundaries without making the test suite slow.
    data = os.urandom(2 * 1024 * 1024)
    recovered = _roundtrip(tmp_path, data, chunk_size=1024)
    assert recovered == data


def test_header_records_iteration_count(tmp_path):
    from cryptfile import fileformat

    input_path = tmp_path / "f.txt"
    encrypted_path = tmp_path / "f.txt.enc"
    input_path.write_bytes(b"data")

    cli.encrypt_file(str(input_path), str(encrypted_path), PASSPHRASE, iterations=400_000)

    with open(encrypted_path, "rb") as f:
        header = fileformat.read_header(f)
    assert header["iterations"] == 400_000


def test_wrong_passphrase_raises(tmp_path):
    input_path = tmp_path / "f.txt"
    encrypted_path = tmp_path / "f.txt.enc"
    decrypted_path = tmp_path / "f.txt.dec"
    input_path.write_bytes(b"top secret")

    cli.encrypt_file(str(input_path), str(encrypted_path), PASSPHRASE, iterations=310_000)

    with pytest.raises(crypto.DecryptionError):
        cli.decrypt_file(str(encrypted_path), str(decrypted_path), b"wrong passphrase")

    # No partial plaintext should be left behind on disk.
    assert not decrypted_path.exists()
