"""
On-disk file format for cryptfile.

Layout:

    MAGIC (8 bytes)            b"CRYPTFIL"
    VERSION (1 byte)           format version, currently 1
    KDF_ITERATIONS (4 bytes)   big-endian uint32
    SALT (16 bytes)            PBKDF2 salt
    NONCE_PREFIX (4 bytes)     random per-file nonce prefix
    CHUNK_SIZE (4 bytes)       big-endian uint32, plaintext bytes per chunk
    ---- header ends here, chunks follow ----
    IS_LAST (1 byte)           0x00 or 0x01, plaintext framing hint
    CHUNK_LEN (4 bytes)        big-endian uint32, length of ciphertext+tag
    CHUNK_DATA (CHUNK_LEN)     ciphertext + 16-byte GCM tag
    ... repeated for each chunk ...

The IS_LAST byte is plaintext and unauthenticated on its own, but it is
also baked into each chunk's GCM associated data (see crypto.py). If an
attacker flips this byte in the file, the AAD used at encryption time
will no longer match what decryption reconstructs, and the GCM tag check
fails. So the flag can be read cheaply before decrypting, but it cannot
be tampered with undetected: authenticity still rests entirely on GCM,
not on trusting the plaintext framing. This also means truncating the
file after a non-final chunk is caught, since decryption never reaches
a chunk whose authenticated flag says "last."

The format is versioned from the start (VERSION byte) so the header
layout or algorithm choices can change later without losing the ability
to read old files: a future reader can branch on VERSION.
"""

import struct

MAGIC = b"CRYPTFIL"
VERSION = 1

# struct format: 4-byte iterations, 16-byte salt, 4-byte nonce prefix, 4-byte chunk size
_HEADER_STRUCT = struct.Struct(">I16s4sI")


class FormatError(Exception):
    """Raised when a file's header or framing does not parse as expected."""


def write_header(f, salt: bytes, nonce_prefix: bytes, iterations: int, chunk_size: int) -> None:
    f.write(MAGIC)
    f.write(struct.pack("B", VERSION))
    f.write(_HEADER_STRUCT.pack(iterations, salt, nonce_prefix, chunk_size))


def read_header(f) -> dict:
    magic = f.read(len(MAGIC))
    if magic != MAGIC:
        raise FormatError("not a cryptfile file (bad magic bytes)")

    version_byte = f.read(1)
    if len(version_byte) != 1:
        raise FormatError("truncated header (missing version)")
    version = version_byte[0]
    if version != VERSION:
        raise FormatError(f"unsupported format version {version}")

    rest = f.read(_HEADER_STRUCT.size)
    if len(rest) != _HEADER_STRUCT.size:
        raise FormatError("truncated header")
    iterations, salt, nonce_prefix, chunk_size = _HEADER_STRUCT.unpack(rest)

    return {
        "version": version,
        "iterations": iterations,
        "salt": salt,
        "nonce_prefix": nonce_prefix,
        "chunk_size": chunk_size,
    }


def write_chunk(f, ciphertext: bytes, is_last: bool) -> None:
    f.write(b"\x01" if is_last else b"\x00")
    f.write(struct.pack(">I", len(ciphertext)))
    f.write(ciphertext)


def read_chunk(f):
    """
    Return (ciphertext, is_last) for the next chunk, or None at a clean
    end of file. is_last here is an unauthenticated framing hint; callers
    must still pass it into decrypt_chunk's AAD and let GCM confirm it.
    """
    is_last_byte = f.read(1)
    if is_last_byte == b"":
        return None
    if len(is_last_byte) != 1:
        raise FormatError("truncated chunk (missing is_last flag)")
    is_last = is_last_byte == b"\x01"

    length_bytes = f.read(4)
    if len(length_bytes) != 4:
        raise FormatError("truncated chunk length field")
    (length,) = struct.unpack(">I", length_bytes)
    data = f.read(length)
    if len(data) != length:
        raise FormatError("truncated chunk data")
    return data, is_last
