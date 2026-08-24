"""
Command-line interface for cryptfile.

`cryptfile encrypt` and `cryptfile decrypt` stream a file through
AES-256-GCM in fixed-size chunks so that large files never need to be
held fully in memory. See crypto.py and fileformat.py for the crypto
and file format details, and README.md for the full design write-up.
"""

import argparse
import getpass
import os
import sys

from . import crypto, fileformat

DEFAULT_SHRED_PASSES = 3


def _read_passphrase(prompt: str, confirm: bool) -> bytes:
    passphrase = getpass.getpass(prompt)
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if passphrase != again:
            raise SystemExit("Passphrases did not match.")
    if not passphrase:
        raise SystemExit("Passphrase cannot be empty.")
    return passphrase.encode("utf-8")


def encrypt_file(input_path: str, output_path: str, passphrase: bytes,
                  iterations: int = crypto.MIN_ITERATIONS,
                  chunk_size: int = crypto.DEFAULT_CHUNK_SIZE) -> None:
    salt = crypto.generate_salt()
    nonce_prefix = crypto.generate_nonce_prefix()
    key = crypto.derive_key(passphrase, salt, iterations)

    tmp_path = output_path + ".partial"
    try:
        with open(input_path, "rb") as infile, open(tmp_path, "wb") as outfile:
            fileformat.write_header(outfile, salt, nonce_prefix, iterations, chunk_size)

            chunk_index = 0
            plaintext = infile.read(chunk_size)
            while True:
                next_plaintext = infile.read(chunk_size)
                is_last = (next_plaintext == b"")
                nonce = crypto.build_nonce(nonce_prefix, chunk_index)
                ciphertext = crypto.encrypt_chunk(
                    key, nonce, plaintext, chunk_index, is_last
                )
                fileformat.write_chunk(outfile, ciphertext, is_last)
                if is_last:
                    break
                plaintext = next_plaintext
                chunk_index += 1
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    else:
        os.replace(tmp_path, output_path)


def decrypt_file(input_path: str, output_path: str, passphrase: bytes) -> None:
    tmp_path = output_path + ".partial"
    try:
        with open(input_path, "rb") as infile:
            header = fileformat.read_header(infile)
            key = crypto.derive_key(passphrase, header["salt"], header["iterations"])

            with open(tmp_path, "wb") as outfile:
                chunk_index = 0
                saw_last = False
                while True:
                    result = fileformat.read_chunk(infile)
                    if result is None:
                        break
                    ciphertext, is_last = result
                    nonce = crypto.build_nonce(header["nonce_prefix"], chunk_index)
                    # decrypt_chunk re-derives the AAD from chunk_index and
                    # is_last and GCM will reject the tag if either was
                    # tampered with, so trusting the plaintext is_last hint
                    # here is safe: it's only used to pick which AAD to
                    # try, and a mismatch just becomes an authentication
                    # failure rather than a silent misread.
                    plaintext = crypto.decrypt_chunk(
                        key, nonce, ciphertext, chunk_index, is_last
                    )
                    outfile.write(plaintext)
                    saw_last = is_last
                    chunk_index += 1

            if not saw_last:
                raise crypto.DecryptionError(
                    "file ended before a final chunk was found "
                    "(file is truncated or corrupted)"
                )
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
    else:
        os.replace(tmp_path, output_path)


def shred_file(path: str, passes: int = DEFAULT_SHRED_PASSES) -> None:
    """
    Best-effort secure delete: overwrite the file with random bytes a few
    times, then remove it. See README's limitations section: on SSDs and
    copy-on-write filesystems this does not guarantee the original data
    is unrecoverable, because wear leveling and journaling can leave
    copies of the data in places this overwrite never touches.
    """
    length = os.path.getsize(path)
    with open(path, "r+b") as f:
        for _ in range(passes):
            f.seek(0)
            f.write(os.urandom(length))
            f.flush()
            os.fsync(f.fileno())
    os.remove(path)


def _default_encrypt_output(input_path: str) -> str:
    return input_path + ".enc"


def _default_decrypt_output(input_path: str) -> str:
    if input_path.endswith(".enc"):
        return input_path[: -len(".enc")]
    return input_path + ".dec"


def cmd_encrypt(args) -> int:
    if not os.path.isfile(args.file):
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 1

    output_path = args.output or _default_encrypt_output(args.file)
    passphrase = _read_passphrase("Passphrase: ", confirm=True)

    encrypt_file(args.file, output_path, passphrase, iterations=args.iterations)
    print(f"Encrypted {args.file} -> {output_path}")

    if args.shred:
        shred_file(args.file)
        print(f"Shredded original file: {args.file} (best-effort, see README)")

    return 0


def cmd_decrypt(args) -> int:
    if not os.path.isfile(args.file):
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 1

    output_path = args.output or _default_decrypt_output(args.file)
    passphrase = _read_passphrase("Passphrase: ", confirm=False)

    try:
        decrypt_file(args.file, output_path, passphrase)
    except fileformat.FormatError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except crypto.DecryptionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"Decrypted {args.file} -> {output_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cryptfile", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="encrypt a file")
    enc.add_argument("file")
    enc.add_argument("-o", "--output", help="output path (default: <file>.enc)")
    enc.add_argument(
        "--iterations", type=int, default=crypto.MIN_ITERATIONS,
        help=f"PBKDF2 iterations (default: {crypto.MIN_ITERATIONS})",
    )
    enc.add_argument(
        "--shred", action="store_true",
        help="best-effort overwrite and delete the original file after encrypting",
    )
    enc.set_defaults(func=cmd_encrypt)

    dec = sub.add_parser("decrypt", help="decrypt a file")
    dec.add_argument("file")
    dec.add_argument("-o", "--output", help="output path (default: strip .enc)")
    dec.set_defaults(func=cmd_decrypt)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
