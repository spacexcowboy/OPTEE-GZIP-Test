/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * decrypt_gzip_ta.h
 *
 * Shared definitions between the Client Application (CA) and the
 * Trusted Application (TA) for the decrypt_gzip example.
 *
 * Container format passed from CA → TA (params[0], MEMREF_INPUT):
 *
 *   Offset  Size   Field
 *   ------  ----   -----
 *      0    16     IV              AES-128-CBC initialisation vector
 *     16    32     HMAC-SHA256     MAC over (IV ‖ Ciphertext) with HMAC_KEY
 *     48     N     Ciphertext      AES-128-CBC(PKCS7-padded plaintext)
 *
 * Total header size = TA_CONTAINER_HDR_SIZE (48 bytes).
 * Ciphertext length N must be a non-zero multiple of TA_AES_BLOCK_SIZE (16).
 *
 * Return value (params[1], MEMREF_OUTPUT):
 *   The raw decrypted bytes — the original .gz file contents.
 *   params[1].memref.size is set by the TA to the actual plaintext length.
 */

#ifndef DECRYPT_GZIP_TA_H
#define DECRYPT_GZIP_TA_H

/*
 * Trusted Application UUID.
 * Must match the BINARY variable in ta/Makefile and user_ta_header_defines.h.
 *
 * String form: a6f79e8d-0b2c-4315-9c8e-7d4b2f6a1e3c
 */
#define TA_DECRYPT_GZIP_UUID \
	{ 0xa6f79e8d, 0x0b2c, 0x4315, \
	  { 0x9c, 0x8e, 0x7d, 0x4b, 0x2f, 0x6a, 0x1e, 0x3c } }

/*
 * Command IDs
 *
 * TA_DECRYPT_GZIP_CMD_DECRYPT
 *   Verifies HMAC-SHA256 over (IV ‖ Ciphertext), then decrypts the
 *   AES-128-CBC payload and returns the plaintext bytes.
 *
 *   params[0] (in,  MEMREF_INPUT ): container buffer (see format above)
 *   params[1] (out, MEMREF_OUTPUT): decrypted plaintext (.gz bytes)
 *   params[2] (unused)
 *   params[3] (unused)
 *
 *   Returns:
 *     TEE_SUCCESS             — success; params[1].memref.size = plaintext len
 *     TEE_ERROR_MAC_INVALID   — HMAC check failed; data not decrypted
 *     TEE_ERROR_BAD_PARAMETERS— malformed container
 *     TEE_ERROR_SHORT_BUFFER  — output buffer too small (size hint updated)
 *     TEE_ERROR_BAD_FORMAT    — invalid PKCS7 padding after decryption
 */
#define TA_DECRYPT_GZIP_CMD_DECRYPT   0

/* Cryptographic constants (must match TA internal values) */
#define TA_AES_KEY_SIZE           16u  /* AES-128: 16-byte key         */
#define TA_AES_BLOCK_SIZE         16u  /* AES block size in bytes       */
#define TA_IV_SIZE                16u  /* CBC IV = one AES block        */
#define TA_HMAC_KEY_SIZE          32u  /* HMAC-SHA256: 32-byte key      */
#define TA_HMAC_SIZE              32u  /* SHA-256 output = 32 bytes     */
#define TA_CONTAINER_HDR_SIZE     (TA_IV_SIZE + TA_HMAC_SIZE)  /* 48 bytes */

/* TEE error code for MAC mismatch (passed back through TEEC_Result) */
#define TA_TEEC_ERROR_MAC_INVALID  0xFFFF3071u

#endif /* DECRYPT_GZIP_TA_H */
