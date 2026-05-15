// SPDX-License-Identifier: BSD-2-Clause
/*
 * decrypt_gzip_ta.c — Trusted Application
 *
 * Receives an AES-128-CBC encrypted payload authenticated with HMAC-SHA256,
 * verifies the MAC, decrypts the ciphertext, and returns the plaintext bytes.
 *
 * The plaintext is expected to be a gzip archive, but the TA treats it as
 * opaque bytes: it does NOT parse, decompress, or validate gzip content.
 *
 * Container format (params[0], MEMREF_INPUT):
 *   Offset  Size  Field
 *   ------  ----  -----
 *      0    16    IV              AES-128-CBC initialisation vector
 *     16    32    HMAC-SHA256     MAC over (IV ‖ Ciphertext) using HMAC_KEY
 *     48     N    Ciphertext      AES-128-CBC(PKCS7-padded plaintext)
 *
 * Decrypted plaintext is returned in params[1] (MEMREF_OUTPUT).
 *
 * ─────────────────────────────────────────────────────────────────────────
 * SECURITY NOTICE — DEMO KEYS
 * ─────────────────────────────────────────────────────────────────────────
 * The AES and HMAC keys below are hard-coded, intentionally visible DEMO
 * keys used only to make the example self-contained and testable without a
 * key-provisioning infrastructure.
 *
 * In any production or security-sensitive deployment you MUST replace these
 * keys with secrets that are:
 *   • provisioned via a Hardware Unique Key (HUK) or Secure Storage,
 *   • derived with a proper KDF (e.g. HKDF seeded from the HUK), and
 *   • never stored or compiled in plaintext.
 * ─────────────────────────────────────────────────────────────────────────
 */

#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <string.h>

#include "decrypt_gzip_ta.h"

/* -------------------------------------------------------------------------
 * Demo key material — FOR DEMONSTRATION ONLY, NOT FOR PRODUCTION USE
 * ------------------------------------------------------------------------- */

/* AES-128 encryption key (16 bytes) */
static const uint8_t DEMO_AES_KEY[TA_AES_KEY_SIZE] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
};

/* HMAC-SHA256 authentication key (32 bytes) */
static const uint8_t DEMO_HMAC_KEY[TA_HMAC_KEY_SIZE] = {
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
	0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30
};

/* -------------------------------------------------------------------------
 * TA lifecycle entry points
 * ------------------------------------------------------------------------- */

TEE_Result TA_CreateEntryPoint(void)
{
	DMSG("decrypt_gzip TA created");
	return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
	DMSG("decrypt_gzip TA destroyed");
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types,
				    TEE_Param params[4],
				    void **sess_ctx)
{
	(void)param_types;
	(void)params;
	(void)sess_ctx;
	DMSG("decrypt_gzip session opened");
	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *sess_ctx)
{
	(void)sess_ctx;
	DMSG("decrypt_gzip session closed");
}

/* -------------------------------------------------------------------------
 * Internal helper: validate PKCS7 padding
 *
 * Returns true when the last pad_val bytes of buf[0..buf_len-1] all equal
 * pad_val and pad_val is in [1, TA_AES_BLOCK_SIZE].
 * ------------------------------------------------------------------------- */
static bool pkcs7_padding_valid(const uint8_t *buf, uint32_t buf_len,
				uint8_t pad_val)
{
	uint32_t i;

	if (pad_val == 0 || pad_val > TA_AES_BLOCK_SIZE)
		return false;
	if (buf_len < (uint32_t)pad_val)
		return false;

	for (i = buf_len - pad_val; i < buf_len; i++) {
		if (buf[i] != pad_val)
			return false;
	}
	return true;
}

/* -------------------------------------------------------------------------
 * Command handler: TA_DECRYPT_GZIP_CMD_DECRYPT
 *
 * Algorithm:
 *   1. Validate parameter types and container size.
 *   2. Compute HMAC-SHA256(HMAC_KEY, IV ‖ Ciphertext) and compare against
 *      the embedded MAC in constant time.  Abort on mismatch.
 *   3. Decrypt with AES-128-CBC(AES_KEY, IV, Ciphertext).
 *   4. Strip PKCS7 padding from the plaintext.
 *   5. Return plaintext length in params[1].memref.size.
 * ------------------------------------------------------------------------- */
static TEE_Result cmd_decrypt(uint32_t param_types, TEE_Param params[4])
{
	TEE_Result res = TEE_SUCCESS;

	/* Input pointers */
	const uint8_t *input_buf;
	uint32_t       input_len;
	const uint8_t *iv;
	const uint8_t *expected_hmac;
	const uint8_t *ciphertext;
	uint32_t       ciphertext_len;

	/* Output */
	uint8_t  *output_buf;
	uint32_t  output_buf_len;
	uint32_t  decrypted_len;
	uint8_t   pad_val;

	/* Crypto handles */
	TEE_ObjectHandle  hmac_key_obj = TEE_HANDLE_NULL;
	TEE_ObjectHandle  aes_key_obj  = TEE_HANDLE_NULL;
	TEE_OperationHandle hmac_op    = TEE_HANDLE_NULL;
	TEE_OperationHandle cipher_op  = TEE_HANDLE_NULL;
	TEE_Attribute attr;

	const uint32_t exp_param_types =
		TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				TEE_PARAM_TYPE_MEMREF_OUTPUT,
				TEE_PARAM_TYPE_NONE,
				TEE_PARAM_TYPE_NONE);

	if (param_types != exp_param_types) {
		EMSG("Bad param_types: 0x%08x (expected 0x%08x)",
		     param_types, exp_param_types);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	input_buf      = (const uint8_t *)params[0].memref.buffer;
	input_len      = params[0].memref.size;
	output_buf     = (uint8_t *)params[1].memref.buffer;
	output_buf_len = params[1].memref.size;

	/* ----------------------------------------------------------------
	 * Validate container dimensions
	 * ---------------------------------------------------------------- */
	if (input_len < TA_CONTAINER_HDR_SIZE + TA_AES_BLOCK_SIZE) {
		EMSG("Input too short: %u bytes (minimum %u)",
		     input_len, TA_CONTAINER_HDR_SIZE + TA_AES_BLOCK_SIZE);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	ciphertext_len = input_len - TA_CONTAINER_HDR_SIZE;

	if ((ciphertext_len % TA_AES_BLOCK_SIZE) != 0) {
		EMSG("Ciphertext length %u is not a multiple of %u",
		     ciphertext_len, TA_AES_BLOCK_SIZE);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	/* Check that the caller's output buffer is large enough.
	 * The plaintext is at most ciphertext_len bytes (before PKCS7 strip). */
	if (output_buf_len < ciphertext_len) {
		EMSG("Output buffer too small: %u < %u",
		     output_buf_len, ciphertext_len);
		params[1].memref.size = ciphertext_len; /* size hint */
		return TEE_ERROR_SHORT_BUFFER;
	}

	/* Parse the three regions of the container */
	iv            = input_buf;
	expected_hmac = input_buf + TA_IV_SIZE;
	ciphertext    = input_buf + TA_CONTAINER_HDR_SIZE;

	/* ----------------------------------------------------------------
	 * Step 1: Authenticate — verify HMAC-SHA256(HMAC_KEY, IV ‖ Ciphertext)
	 * ---------------------------------------------------------------- */

	TEE_InitRefAttribute(&attr, TEE_ATTR_HMAC_KEY,
			     (void *)(uintptr_t)DEMO_HMAC_KEY,
			     TA_HMAC_KEY_SIZE);

	res = TEE_AllocateTransientObject(TEE_TYPE_HMAC_SHA256,
					 TA_HMAC_KEY_SIZE * 8,
					 &hmac_key_obj);
	if (res != TEE_SUCCESS) {
		EMSG("AllocateTransientObject(HMAC key) 0x%08x", res);
		goto cleanup;
	}

	res = TEE_PopulateTransientObject(hmac_key_obj, &attr, 1);
	if (res != TEE_SUCCESS) {
		EMSG("PopulateTransientObject(HMAC key) 0x%08x", res);
		goto cleanup;
	}

	res = TEE_AllocateOperation(&hmac_op, TEE_ALG_HMAC_SHA256,
				    TEE_MODE_MAC, TA_HMAC_KEY_SIZE * 8);
	if (res != TEE_SUCCESS) {
		EMSG("AllocateOperation(HMAC-SHA256) 0x%08x", res);
		goto cleanup;
	}

	res = TEE_SetOperationKey(hmac_op, hmac_key_obj);
	if (res != TEE_SUCCESS) {
		EMSG("SetOperationKey(HMAC) 0x%08x", res);
		goto cleanup;
	}

	/* Compute HMAC over IV then (as final block) the ciphertext.
	 * TEE_MACCompareFinal processes its `message` argument as the last
	 * data chunk and does a constant-time comparison internally. */
	TEE_MACInit(hmac_op, NULL, 0);
	TEE_MACUpdate(hmac_op, (void *)(uintptr_t)iv, TA_IV_SIZE);
	res = TEE_MACCompareFinal(hmac_op,
				  (void *)(uintptr_t)ciphertext, ciphertext_len,
				  (void *)(uintptr_t)expected_hmac, TA_HMAC_SIZE);
	if (res != TEE_SUCCESS) {
		EMSG("HMAC verification FAILED (0x%08x) — aborting decryption",
		     res);
		res = TEE_ERROR_MAC_INVALID;
		goto cleanup;
	}
	DMSG("HMAC-SHA256 verified OK");

	/* ----------------------------------------------------------------
	 * Step 2: Decrypt — AES-128-CBC, no-padding mode (strip manually)
	 * ---------------------------------------------------------------- */

	TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE,
			     (void *)(uintptr_t)DEMO_AES_KEY,
			     TA_AES_KEY_SIZE);

	res = TEE_AllocateTransientObject(TEE_TYPE_AES, TA_AES_KEY_SIZE * 8,
					 &aes_key_obj);
	if (res != TEE_SUCCESS) {
		EMSG("AllocateTransientObject(AES key) 0x%08x", res);
		goto cleanup;
	}

	res = TEE_PopulateTransientObject(aes_key_obj, &attr, 1);
	if (res != TEE_SUCCESS) {
		EMSG("PopulateTransientObject(AES key) 0x%08x", res);
		goto cleanup;
	}

	res = TEE_AllocateOperation(&cipher_op, TEE_ALG_AES_CBC_NOPAD,
				    TEE_MODE_DECRYPT, TA_AES_KEY_SIZE * 8);
	if (res != TEE_SUCCESS) {
		EMSG("AllocateOperation(AES-CBC-NOPAD) 0x%08x", res);
		goto cleanup;
	}

	res = TEE_SetOperationKey(cipher_op, aes_key_obj);
	if (res != TEE_SUCCESS) {
		EMSG("SetOperationKey(AES-CBC) 0x%08x", res);
		goto cleanup;
	}

	/* IV is used to initialise the CBC chaining value */
	TEE_CipherInit(cipher_op, (void *)(uintptr_t)iv, TA_IV_SIZE);

	decrypted_len = output_buf_len;
	res = TEE_CipherDoFinal(cipher_op,
				(void *)(uintptr_t)ciphertext, ciphertext_len,
				output_buf, &decrypted_len);
	if (res != TEE_SUCCESS) {
		EMSG("CipherDoFinal 0x%08x", res);
		goto cleanup;
	}

	/* Sanity: AES-CBC-NOPAD output == input length */
	if (decrypted_len != ciphertext_len) {
		EMSG("Unexpected decrypted length %u (expected %u)",
		     decrypted_len, ciphertext_len);
		res = TEE_ERROR_GENERIC;
		goto cleanup;
	}

	/* ----------------------------------------------------------------
	 * Step 3: Strip PKCS7 padding
	 * ---------------------------------------------------------------- */
	pad_val = output_buf[decrypted_len - 1];
	if (!pkcs7_padding_valid(output_buf, decrypted_len, pad_val)) {
		EMSG("Invalid PKCS7 padding (last byte = 0x%02x)", pad_val);
		res = TEE_ERROR_BAD_FORMAT;
		goto cleanup;
	}

	params[1].memref.size = decrypted_len - (uint32_t)pad_val;
	DMSG("Decrypted %u → %u bytes (stripped %u pad bytes)",
	     ciphertext_len, params[1].memref.size, pad_val);

cleanup:
	if (hmac_key_obj != TEE_HANDLE_NULL)
		TEE_FreeTransientObject(hmac_key_obj);
	if (aes_key_obj  != TEE_HANDLE_NULL)
		TEE_FreeTransientObject(aes_key_obj);
	if (hmac_op      != TEE_HANDLE_NULL)
		TEE_FreeOperation(hmac_op);
	if (cipher_op    != TEE_HANDLE_NULL)
		TEE_FreeOperation(cipher_op);

	return res;
}

/* -------------------------------------------------------------------------
 * TA command dispatch
 * ------------------------------------------------------------------------- */

TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx,
				      uint32_t cmd_id,
				      uint32_t param_types,
				      TEE_Param params[4])
{
	(void)sess_ctx;

	switch (cmd_id) {
	case TA_DECRYPT_GZIP_CMD_DECRYPT:
		return cmd_decrypt(param_types, params);
	default:
		EMSG("Unknown command 0x%08x", cmd_id);
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}
