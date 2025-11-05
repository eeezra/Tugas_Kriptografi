
#!/usr/bin/env python3
"""
crypto_app.py

AES-256-CBC CLI encrypt/decrypt with PBKDF2 (salt) and PKCS7 padding.
Output format (hex): salt(16 bytes) || iv(16 bytes) || ciphertext

Usage examples:
  Encrypt text:
    python3 crypto_app.py enc-text --text "Halo dunia"
    (will ask password if not provided via --password)
  Decrypt text:
    python3 crypto_app.py dec-text --hex <hexstring>
  Encrypt file:
    python3 crypto_app.py enc-file input.txt output.enc
  Decrypt file:
    python3 crypto_app.py dec-file input.enc output.txt

Requirements:
  pip install cryptography
"""

import argparse
import os
import sys
from getpass import getpass
from binascii import hexlify, unhexlify

from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidKey, InvalidSignature, InvalidTag
from cryptography.hazmat.backends import default_backend

# Parameters
SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32  # 256 bits
PBKDF2_ITERS = 200_000
MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MB

backend = default_backend()

def derive_key(password: bytes, salt: bytes, iterations: int = PBKDF2_ITERS) -> bytes:
    """
    Derive a 32-byte key from a password and salt using PBKDF2-HMAC-SHA256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
        backend=backend,
    )
    return kdf.derive(password)


def aes_cbc_encrypt_bytes(key: bytes, iv: bytes, data: bytes) -> bytes:
    """
    Encrypt bytes with AES-256-CBC and PKCS7 padding.
    """
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    return ct


def aes_cbc_decrypt_bytes(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt bytes with AES-256-CBC and remove PKCS7 padding.
    Raises ValueError if unpadding fails (bad password or corrupted data).
    """
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=backend)
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    try:
        data = unpadder.update(padded) + unpadder.finalize()
    except ValueError as e:
        # This typically means wrong padding -> wrong password or corrupted ciphertext
        raise ValueError("Gagal melakukan unpad: kemungkinan password salah atau data korup.") from e
    return data


def encrypt_text(plaintext: str, password: str) -> str:
    """
    Encrypt a UTF-8 text and return hex(salt||iv||ciphertext).
    """
    pt_bytes = plaintext.encode("utf-8")
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    key = derive_key(password.encode("utf-8"), salt)
    ct = aes_cbc_encrypt_bytes(key, iv, pt_bytes)
    out = salt + iv + ct
    return hexlify(out).decode("utf-8")


def decrypt_hex_to_text(hex_input: str, password: str) -> str:
    """
    Decrypt hex(salt||iv||ciphertext) and return UTF-8 plaintext.
    """
    try:
        raw = unhexlify(hex_input)
    except Exception as e:
        raise ValueError("Input bukan hex valid.") from e

    if len(raw) < (SALT_SIZE + IV_SIZE + 1):
        raise ValueError("Input terlalu pendek atau tidak dalam format salt||iv||ciphertext.")

    salt = raw[:SALT_SIZE]
    iv = raw[SALT_SIZE:SALT_SIZE + IV_SIZE]
    ciphertext = raw[SALT_SIZE + IV_SIZE:]
    key = derive_key(password.encode("utf-8"), salt)
    plaintext_bytes = aes_cbc_decrypt_bytes(key, iv, ciphertext)
    return plaintext_bytes.decode("utf-8", errors="replace")


def encrypt_file(inpath: str, outpath: str, password: str):
    """
    Encrypt a file (binary-safe). Writes hex string to outpath.
    """
    if not os.path.isfile(inpath):
        raise FileNotFoundError("File input tidak ditemukan.")
    size = os.path.getsize(inpath)
    if size > MAX_FILE_BYTES:
        raise ValueError("File lebih besar dari 1 MB (batas tugas).")

    with open(inpath, "rb") as f:
        data = f.read()

    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    key = derive_key(password.encode("utf-8"), salt)
    ct = aes_cbc_encrypt_bytes(key, iv, data)
    out_raw = salt + iv + ct
    # write hex as text
    with open(outpath, "w", encoding="utf-8") as fw:
        fw.write(hexlify(out_raw).decode("utf-8"))


def decrypt_file(inpath: str, outpath: str, password: str):
    """
    Decrypt a file that contains hex(salt||iv||ciphertext) and write binary output.
    """
    if not os.path.isfile(inpath):
        raise FileNotFoundError("File input tidak ditemukan.")
    size = os.path.getsize(inpath)
    # hex roughly doubles size; allow some tolerance
    if size > (MAX_FILE_BYTES * 3):
        # Too big; likely not from acceptable source
        raise ValueError("File cipher terlalu besar (kemungkinan tidak valid untuk tugas ini).")

    with open(inpath, "r", encoding="utf-8") as f:
        hexdata = f.read().strip()

    try:
        raw = unhexlify(hexdata)
    except Exception as e:
        raise ValueError("File bukan hex-encoded atau korup.") from e

    if len(raw) < (SALT_SIZE + IV_SIZE + 1):
        raise ValueError("File cipher terlalu pendek / format tidak valid.")

    salt = raw[:SALT_SIZE]
    iv = raw[SALT_SIZE:SALT_SIZE + IV_SIZE]
    ciphertext = raw[SALT_SIZE + IV_SIZE:]
    key = derive_key(password.encode("utf-8"), salt)
    plaintext = aes_cbc_decrypt_bytes(key, iv, ciphertext)
    with open(outpath, "wb") as fw:
        fw.write(plaintext)

def main():
    parser = argparse.ArgumentParser(
        description="AES-256-CBC encrypt/decrypt (salt||iv||ciphertext hex)."
    )
    sub = parser.add_subparsers(dest="cmd") # Removed required=True

    # encrypt text
    e_text = sub.add_parser("enc-text", help="Encrypt a short text (prints hex).")
    e_text.add_argument("--text", "-t", help="Plaintext to encrypt (if omitted, will ask).")
    e_text.add_argument("--password", "-p", help="Password (if omitted, will ask).")

    # decrypt text
    d_text = sub.add_parser("dec-text", help="Decrypt hex input to plaintext (prints).")
    d_text.add_argument("--hex", "-x", help="Hex input (if omitted, will ask).")
    d_text.add_argument("--password", "-p", help="Password (if omitted, will ask).")

    # encrypt file
    e_file = sub.add_parser("enc-file", help="Encrypt file (max 1MB).")
    e_file.add_argument("infile", help="Input file path")
    e_file.add_argument("outfile", help="Output file path (.enc) or any name")

    # decrypt file
    d_file = sub.add_parser("dec-file", help="Decrypt file (hex) to output file.")
    d_file.add_argument("infile", help="Input hex file path")
    d_file.add_argument("outfile", help="Decrypted output file path")

    # Check if running in Colab and provide empty args if so
    if 'google.colab' in sys.modules:
        args = parser.parse_args([])
    else:
        args = parser.parse_args()


    try:
        if args.cmd == "enc-text":
            text = args.text if args.text is not None else input("Masukkan plaintext: ")
            pwd = args.password if args.password is not None else getpass("Password: ")
            res = encrypt_text(text, pwd)
            print(res)

        elif args.cmd == "dec-text":
            hx = args.hex if args.hex is not None else input("Masukkan hex (salt||iv||ct): ")
            pwd = args.password if args.password is not None else getpass("Password: ")
            pt = decrypt_hex_to_text(hx, pwd)
            print(pt)

        elif args.cmd == "enc-file":
            pwd = getpass("Password: ")
            encrypt_file(args.infile, args.outfile, pwd)
            print("File berhasil dienkripsi ->", args.outfile)

        elif args.cmd == "dec-file":
            pwd = getpass("Password: ")
            decrypt_file(args.infile, args.outfile, pwd)
            print("File berhasil didekripsi ->", args.outfile)

        else:
            # If no command is provided (e.g., in Colab without arguments), print help
            parser.print_help()

    except Exception as e:
        # Print friendly error for common issues
        print("Error:", str(e))
        sys.exit(1)


if __name__ == "__main__":
    main()
