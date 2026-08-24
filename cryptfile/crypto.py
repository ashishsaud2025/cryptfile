"""
Key derivation and chunked authenticated encryption primitives.

This module wraps the `cryptography` library's hazmat primitives. It does
not implement any cryptographic algorithm itself. Hand-rolling AES-GCM or
PBKDF2 would be an anti-pattern for a tool like this; the value of this
project is in correct usage and key/nonce management, not in reimplementing
primitives that are easy to get subtly wrong.
"""

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# OWASP's current baseline recommendation for PBKDF2-HMAC-SHA256.
# Stored in the file header so it can be raised for new files without
# breaking the ability to decrypt files written with a lower count.
MIN_ITERATIONS = 310_000

SALT_SIZE = 16          # bytes
NONCE_PREFIX_SIZE = 4   # bytes, random per file
NONCE_COUNTER_SIZE = 8  # bytes, big-endian chunk counter
NONCE_SIZE = NONCE_PREFIX_SIZE + NONCE_COUNTER_SIZE  # 12 bytes == 96 bits
KEY_SIZE = 32            # 256-bit key
TAG_SIZE = 16            # GCM authentication tag, appended by AESGCM

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB plaintext per chunk


class DecryptionError(Exception):
    """Raised when a chunk fails authentication or the passphrase is wrong."""


def generate_salt() -> bytes:
    return os.urandom(SALT_SIZE)


def generate_nonce_prefix() -> bytes:
    return os.urandom(NONCE_PREFIX_SIZE)


def derive_key(passphrase: bytes, salt: bytes, iterations: int) -> bytes:
    """
    Derive a 256-bit key from a passphrase and salt using PBKDF2-HMAC-SHA256.

    The salt must be freshly random per file and stored alongside the
    ciphertext, never a fixed or hardcoded value. Reusing a salt across
    files means an attacker who cracks one passphrase gets a head start
    on every other file that shares it.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase)


def build_nonce(nonce_prefix: bytes, chunk_index: int) -> bytes:
    """
    Build a 96-bit GCM nonce for a given chunk.

    The nonce is a random 4-byte per-file prefix followed by an 8-byte
    big-endian counter starting at 0. Because the key itself is unique
    per file (fresh salt each time), a monotonically increasing counter
    is sufficient to guarantee the nonce is never reused with the same
    key, which is the property AES-GCM actually requires. The random
    prefix is extra insurance: it means even a bug that resets the
    counter to 0 in two different files is very unlikely to produce an
    identical (key, nonce) pair across files, since the derived keys
    differ anyway.
    """
    if chunk_index >= 2 ** (NONCE_COUNTER_SIZE * 8):
        raise OverflowError("chunk counter exceeded nonce counter space")
    return nonce_prefix + struct.pack(">Q", chunk_index)


def _chunk_aad(chunk_index: int, is_last: bool) -> bytes:
    """
    Associated data bound to each chunk: its position in the stream and
    whether it is the final chunk.

    Binding the index stops an attacker from silently reordering or
    splicing chunks from elsewhere; binding the is_last flag stops an
    attacker from truncating the file, since a truncated stream will
    never contain a chunk whose AAD says it was the last one, and
    decrypt() checks for that explicitly.
    """
    return struct.pack(">Q", chunk_index) + (b"\x01" if is_last else b"\x00")


def encrypt_chunk(key: bytes, nonce: bytes, plaintext: bytes,
                   chunk_index: int, is_last: bool) -> bytes:
    aesgcm = AESGCM(key)
    aad = _chunk_aad(chunk_index, is_last)
    return aesgcm.encrypt(nonce, plaintext, aad)


def decrypt_chunk(key: bytes, nonce: bytes, ciphertext: bytes,
                   chunk_index: int, is_last: bool) -> bytes:
    aesgcm = AESGCM(key)
    aad = _chunk_aad(chunk_index, is_last)
    try:
        return aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError(
            f"chunk {chunk_index} failed authentication "
            "(wrong passphrase, corrupted file, or tampering)"
        ) from exc
