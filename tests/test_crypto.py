import pytest

from cryptfile import crypto


def test_derive_key_length():
    salt = crypto.generate_salt()
    key = crypto.derive_key(b"correct horse", salt, 310_000)
    assert len(key) == crypto.KEY_SIZE


def test_derive_key_deterministic_for_same_inputs():
    salt = crypto.generate_salt()
    key_a = crypto.derive_key(b"same password", salt, 310_000)
    key_b = crypto.derive_key(b"same password", salt, 310_000)
    assert key_a == key_b


def test_derive_key_differs_with_different_salt():
    key_a = crypto.derive_key(b"same password", crypto.generate_salt(), 310_000)
    key_b = crypto.derive_key(b"same password", crypto.generate_salt(), 310_000)
    assert key_a != key_b


def test_encrypt_decrypt_chunk_roundtrip():
    key = crypto.derive_key(b"pw", crypto.generate_salt(), 310_000)
    nonce = crypto.build_nonce(crypto.generate_nonce_prefix(), 0)
    plaintext = b"hello chunk"
    ciphertext = crypto.encrypt_chunk(key, nonce, plaintext, chunk_index=0, is_last=True)
    recovered = crypto.decrypt_chunk(key, nonce, ciphertext, chunk_index=0, is_last=True)
    assert recovered == plaintext


def test_wrong_key_fails_cleanly():
    salt = crypto.generate_salt()
    prefix = crypto.generate_nonce_prefix()
    key = crypto.derive_key(b"right password", salt, 310_000)
    wrong_key = crypto.derive_key(b"wrong password", salt, 310_000)
    nonce = crypto.build_nonce(prefix, 0)

    ciphertext = crypto.encrypt_chunk(key, nonce, b"secret data", 0, True)

    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_chunk(wrong_key, nonce, ciphertext, 0, True)


def test_tampered_ciphertext_fails_cleanly():
    key = crypto.derive_key(b"pw", crypto.generate_salt(), 310_000)
    prefix = crypto.generate_nonce_prefix()
    nonce = crypto.build_nonce(prefix, 0)
    ciphertext = bytearray(crypto.encrypt_chunk(key, nonce, b"secret data", 0, True))

    ciphertext[0] ^= 0xFF  # flip a bit in the ciphertext

    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_chunk(key, nonce, bytes(ciphertext), 0, True)


def test_wrong_aad_fails_cleanly():
    """Changing chunk_index or is_last changes the AAD, which must also
    cause authentication to fail, since that is what protects against
    chunk reordering and truncation."""
    key = crypto.derive_key(b"pw", crypto.generate_salt(), 310_000)
    prefix = crypto.generate_nonce_prefix()
    nonce = crypto.build_nonce(prefix, 3)
    ciphertext = crypto.encrypt_chunk(key, nonce, b"data", chunk_index=3, is_last=False)

    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_chunk(key, nonce, ciphertext, chunk_index=3, is_last=True)

    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_chunk(key, nonce, ciphertext, chunk_index=4, is_last=False)


def test_nonce_uniqueness_across_chunks_in_one_file():
    prefix = crypto.generate_nonce_prefix()
    nonces = [crypto.build_nonce(prefix, i) for i in range(1000)]
    assert len(set(nonces)) == len(nonces)


def test_nonce_prefix_differs_across_generations():
    prefixes = {crypto.generate_nonce_prefix() for _ in range(50)}
    # Not a formal proof of uniqueness, but 50 draws from urandom colliding
    # would indicate a broken RNG, not bad luck.
    assert len(prefixes) == 50
