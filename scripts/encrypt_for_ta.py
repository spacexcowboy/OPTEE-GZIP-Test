#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""
encrypt_for_ta.py — Encrypt a file for the decrypt_gzip TA example.

Produces a binary container in the format expected by the Trusted Application:

    Offset   Size   Field
    ------   ----   -----
       0      16    IV              Random AES-128-CBC initialisation vector
      16      32    HMAC-SHA256     MAC over (IV ‖ Ciphertext) with HMAC_KEY
      48       N    Ciphertext      AES-128-CBC(PKCS7-padded plaintext)

Usage:
    python3 encrypt_for_ta.py <input.gz> <output.enc>

Example:
    python3 scripts/encrypt_for_ta.py archive.gz archive.gz.enc
    # Then on the OP-TEE target:
    decrypt_gzip archive.gz.enc recovered.gz

Requirements:
    pip install cryptography

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SECURITY NOTICE — DEMO KEYS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
The keys below are hard-coded DEMO keys that match DEMO_AES_KEY and
DEMO_HMAC_KEY in decrypt_gzip/ta/decrypt_gzip_ta.c.  They are intentionally
visible so the example is self-contained.

DO NOT use these keys for anything beyond local development/testing.
In production, provision keys through a secure channel and store them only
inside the Trusted Application's Secure Storage or derive them from the
device's Hardware Unique Key (HUK).
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

import hashlib
import hmac as hmac_module
import os
import sys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
except ImportError:
    sys.exit(
        "Error: the 'cryptography' package is required.\n"
        "Install it with:  pip install cryptography\n"
    )

# ---------------------------------------------------------------------------
# Demo key material — must match decrypt_gzip/ta/decrypt_gzip_ta.c
# FOR DEMONSTRATION ONLY — NOT FOR PRODUCTION USE
# ---------------------------------------------------------------------------

AES_KEY: bytes = bytes([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
])  # 16 bytes — AES-128

HMAC_KEY: bytes = bytes([
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
])  # 32 bytes — HMAC-SHA256

AES_BLOCK_SIZE: int = 16


def pkcs7_pad(data: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    """Return *data* with PKCS7 padding applied to a *block_size* boundary."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def encrypt(plaintext: bytes) -> bytes:
    """
    Encrypt *plaintext* and return the TA container:

        IV (16 B) ‖ HMAC-SHA256(HMAC_KEY, IV ‖ Ciphertext) (32 B) ‖ Ciphertext

    A fresh random IV is generated on every call.
    """
    iv: bytes = os.urandom(AES_BLOCK_SIZE)
    padded: bytes = pkcs7_pad(plaintext)

    cipher = Cipher(
        algorithms.AES(AES_KEY),
        modes.CBC(iv),
        backend=default_backend(),
    )
    encryptor = cipher.encryptor()
    ciphertext: bytes = encryptor.update(padded) + encryptor.finalize()

    # HMAC is computed over (IV ‖ Ciphertext) — same order as the TA verifies
    mac: bytes = hmac_module.new(
        HMAC_KEY, iv + ciphertext, hashlib.sha256
    ).digest()

    return iv + mac + ciphertext


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(
            f"Usage: {sys.argv[0]} <input.gz> <output.enc>\n"
            "\n"
            "  <input.gz>   The gzip archive to encrypt\n"
            "  <output.enc> Destination for the encrypted container\n"
        )

    input_path: str = sys.argv[1]
    output_path: str = sys.argv[2]

    try:
        with open(input_path, "rb") as fh:
            plaintext = fh.read()
    except OSError as exc:
        sys.exit(f"Error reading '{input_path}': {exc}")

    container: bytes = encrypt(plaintext)

    try:
        with open(output_path, "wb") as fh:
            fh.write(container)
    except OSError as exc:
        sys.exit(f"Error writing '{output_path}': {exc}")

    ct_len = len(container) - 48  # subtract IV + HMAC header
    print(f"Input:      {len(plaintext):>10,} bytes  ({input_path})")
    print(f"Container:  {len(container):>10,} bytes  ({output_path})")
    print(f"  IV:             16 bytes  (offset   0)")
    print(f"  HMAC-SHA256:    32 bytes  (offset  16)")
    print(f"  Ciphertext: {ct_len:>6,} bytes  (offset  48)")


if __name__ == "__main__":
    main()
