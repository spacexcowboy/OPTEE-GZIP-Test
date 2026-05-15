# OPTEE-GZIP-Test

An OP-TEE example application that receives an **AES-128-CBC + HMAC-SHA256**
encrypted gzip archive from the Linux normal world, verifies its integrity,
decrypts it inside a Trusted Application, and returns the original `.gz` bytes.

---

## Table of Contents

1. [Overview](#overview)
2. [Repository Layout](#repository-layout)
3. [Container Format](#container-format)
4. [Cryptographic Design](#cryptographic-design)
5. [Build Instructions](#build-instructions)
6. [Running the Example](#running-the-example)
7. [Security Caveats](#security-caveats)
8. [Troubleshooting](#troubleshooting)

---

## Overview

```
Linux (Normal World)                      OP-TEE (Secure World)
─────────────────────                     ─────────────────────
decrypt_gzip CA                           decrypt_gzip TA
  │                                           │
  │  1. Read encrypted container from disk    │
  │  2. TEEC_OpenSession ──────────────────►  │
  │  3. TEEC_InvokeCommand ────────────────►  │  Verify HMAC-SHA256
  │     params[0] = IV ‖ HMAC ‖ Ciphertext   │  Decrypt AES-128-CBC
  │  4. ◄──────────── plaintext (.gz bytes)  │  Strip PKCS7 padding
  │  5. Write output .gz to disk              │
```

The Trusted Application (TA) **only** decrypts authenticated ciphertext and
returns raw bytes.  It does **not** parse or validate gzip content — the
plaintext is treated as an opaque byte stream.

---

## Repository Layout

```
.
├── decrypt_gzip/
│   ├── include/
│   │   └── decrypt_gzip_ta.h      Shared constants (UUID, command IDs,
│   │                               container field sizes)
│   ├── ta/
│   │   ├── decrypt_gzip_ta.c      Trusted Application source
│   │   ├── user_ta_header_defines.h  TA metadata (UUID, stack/heap sizes)
│   │   ├── sub.mk                 TA build source list
│   │   └── Makefile               TA build rules (requires TA_DEV_KIT_DIR)
│   ├── host/
│   │   ├── main.c                 Client Application source
│   │   └── Makefile               CA build rules (requires libteec)
│   └── Makefile                   Top-level orchestration
├── scripts/
│   └── encrypt_for_ta.py          Python helper: encrypt a .gz for the TA
└── README.md
```

---

## Container Format

The CA sends a single binary blob to the TA (TA parameter `params[0]`):

| Offset | Size | Field | Description |
|--------|------|-------|-------------|
| 0 | 16 B | **IV** | Random AES-128-CBC initialisation vector |
| 16 | 32 B | **HMAC-SHA256** | MAC over `IV ‖ Ciphertext` using `HMAC_KEY` |
| 48 | N B | **Ciphertext** | `AES-128-CBC(PKCS7-padded plaintext)` |

- `N` must be a non-zero multiple of 16 (AES block size).
- Total header size: **48 bytes** (`TA_CONTAINER_HDR_SIZE`).

The TA returns the decrypted plaintext bytes in `params[1]` with the actual
length set in `params[1].memref.size`.

---

## Cryptographic Design

### Authentication (Encrypt-then-MAC)

The scheme follows the **Encrypt-then-MAC** construction:

1. Plaintext is PKCS7-padded and encrypted with AES-128-CBC.
2. `HMAC-SHA256(HMAC_KEY, IV ‖ Ciphertext)` is computed over the IV and
   the full ciphertext.
3. The container is: `IV ‖ HMAC ‖ Ciphertext`.

The TA **verifies the HMAC before decrypting**.  If the MAC does not match,
`TEE_ERROR_MAC_INVALID` is returned and no decryption is attempted.

### Key material

Two static demo keys are used (defined in both `ta/decrypt_gzip_ta.c` and
`scripts/encrypt_for_ta.py`):

| Key | Size | Hex value |
|-----|------|-----------|
| `AES_KEY` | 16 B | `01 02 03 … 10` |
| `HMAC_KEY` | 32 B | `11 12 13 … 30` |

> **⚠ These are demonstration keys — see [Security Caveats](#security-caveats).**

### OP-TEE Internal Core API primitives used

| Operation | GP TEE API function |
|-----------|---------------------|
| Load HMAC key | `TEE_AllocateTransientObject` / `TEE_PopulateTransientObject` |
| Compute/verify MAC | `TEE_AllocateOperation(TEE_ALG_HMAC_SHA256)` · `TEE_MACInit` · `TEE_MACUpdate` · `TEE_MACCompareFinal` |
| Load AES key | `TEE_AllocateTransientObject(TEE_TYPE_AES)` |
| Decrypt | `TEE_AllocateOperation(TEE_ALG_AES_CBC_NOPAD)` · `TEE_CipherInit` · `TEE_CipherDoFinal` |

---

## Build Instructions

### Prerequisites

| Component | Where to get it |
|-----------|----------------|
| OP-TEE OS build with exported TA dev-kit | [optee_os](https://github.com/OP-TEE/optee_os) |
| OP-TEE client library (`libteec`) | [optee_client](https://github.com/OP-TEE/optee_client) |
| ARM cross-compiler (for AArch64 targets) | `aarch64-linux-gnu-gcc` |
| Python 3 + `cryptography` package | `pip install cryptography` |

### Build the Trusted Application (TA)

```bash
export TA_DEV_KIT_DIR=/path/to/optee_os/out/arm/export-ta_arm64

make -C decrypt_gzip ta
# Output: decrypt_gzip/ta/a6f79e8d-0b2c-4315-9c8e-7d4b2f6a1e3c.ta
```

> For a 32-bit ARMv7 target replace `export-ta_arm64` with `export-ta_arm32`.

### Build the Client Application (CA)

```bash
export CROSS_COMPILE=aarch64-linux-gnu-

make -C decrypt_gzip host
# Output: decrypt_gzip/host/decrypt_gzip
```

If `pkg-config` cannot find `libteec`, set the paths manually:

```bash
make -C decrypt_gzip host \
    TEEC_CFLAGS="-I/path/to/optee_client/out/export/usr/include" \
    TEEC_LDFLAGS="-L/path/to/optee_client/out/export/usr/lib -lteec"
```

### Build both in one step

```bash
export TA_DEV_KIT_DIR=...
export CROSS_COMPILE=aarch64-linux-gnu-

make -C decrypt_gzip
```

---

## Running the Example

### Step 1 — Encrypt a `.gz` file on the host machine

```bash
pip install cryptography          # one-time setup

python3 scripts/encrypt_for_ta.py archive.gz archive.gz.enc
```

Example output:
```
Input:           12,345 bytes  (archive.gz)
Container:       12,400 bytes  (archive.gz.enc)
  IV:                16 bytes  (offset   0)
  HMAC-SHA256:       32 bytes  (offset  16)
  Ciphertext:    12,352 bytes  (offset  48)
```

### Step 2 — Deploy to the OP-TEE target

Copy the following files to the target board / QEMU image:

```bash
# TA binary — must live in /lib/optee_armtz/
scp decrypt_gzip/ta/a6f79e8d-0b2c-4315-9c8e-7d4b2f6a1e3c.ta \
    root@target:/lib/optee_armtz/

# Client Application
scp decrypt_gzip/host/decrypt_gzip root@target:/usr/bin/

# Encrypted archive
scp archive.gz.enc root@target:/tmp/
```

### Step 3 — Run the CA on the target

```bash
# On the target (ensure tee-supplicant is running)
decrypt_gzip /tmp/archive.gz.enc /tmp/recovered.gz

# Verify the recovered file
file /tmp/recovered.gz            # should report "gzip compressed data"
gunzip -t /tmp/recovered.gz       # should exit 0
```

Expected CA output:
```
Sending 12400-byte container to TA for decryption...
Received 12345 bytes of plaintext from TA.
Decrypted .gz written to '/tmp/recovered.gz'.
```

---

## Security Caveats

This example is intentionally simplified to illustrate OP-TEE integration.
**Do not use it in production without addressing the following:**

1. **Hard-coded demo keys** — `DEMO_AES_KEY` and `DEMO_HMAC_KEY` are compiled
   in plaintext in both the TA and the encryption script.  Any attacker with
   access to the TA binary or this repository can decrypt any container.
   In production, derive keys from the device's Hardware Unique Key (HUK)
   using a Key Derivation Function (e.g., HKDF), or provision them via
   [OP-TEE Secure Storage](https://optee.readthedocs.io/en/latest/architecture/secure_storage.html).

2. **No key rotation** — A single static key is used for all invocations.
   Production systems should support key versioning and rotation.

3. **No replay protection** — The container format does not include a nonce,
   counter, or timestamp.  The same ciphertext can be replayed to the TA.
   Add a monotonic counter or session-bound nonce for replay protection.

4. **AES-128-CBC + HMAC-SHA256** — This is a secure construction when
   implemented correctly (Encrypt-then-MAC).  For new designs, consider
   an AEAD cipher such as AES-256-GCM, which provides both confidentiality
   and integrity in a single pass and is less error-prone to implement.

5. **Output buffer sizing** — The CA allocates an output buffer equal to the
   ciphertext length (before PKCS7 stripping).  For production use, consider
   a two-pass approach: first query the exact plaintext length, then allocate
   precisely.

---

## Troubleshooting

| Symptom | Likely cause |
|---------|-------------|
| `TEEC_OpenSession` fails with `0xFFFF0008` | TA binary not in `/lib/optee_armtz/` or `tee-supplicant` not running |
| CA returns `HMAC verification failed` | Encrypted file was modified, or the wrong keys were used |
| `TA_DEV_KIT_DIR` not found | `export TA_DEV_KIT_DIR=…` was not set before running `make` |
| `pkg-config: libteec not found` | Set `TEEC_CFLAGS` and `TEEC_LDFLAGS` manually (see Build section) |
| Decrypted file fails `gunzip -t` | The input `.gz` was valid but the wrong file was encrypted |
