// SPDX-License-Identifier: BSD-2-Clause
/*
 * main.c — decrypt_gzip Client Application (CA)
 *
 * Reads an encrypted container file, sends it to the decrypt_gzip Trusted
 * Application running inside OP-TEE, and writes the decrypted bytes (the
 * original .gz file) to an output file.
 *
 * Usage:
 *   decrypt_gzip <encrypted_input_file> <output_gz_file>
 *
 * Produce <encrypted_input_file> with the helper script:
 *   python3 scripts/encrypt_for_ta.py input.gz input.gz.enc
 *
 * Container format expected by the TA:
 *   [IV: 16 bytes][HMAC-SHA256: 32 bytes][Ciphertext: N bytes]
 *
 * Prerequisite: tee-supplicant must be running and the TA binary must be
 * installed in /lib/optee_armtz/.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <tee_client_api.h>

#include "decrypt_gzip_ta.h"

/* -------------------------------------------------------------------------
 * I/O helpers
 * ------------------------------------------------------------------------- */

static int read_file(const char *path, uint8_t **buf_out, size_t *len_out)
{
	FILE *f;
	long  fsize;
	uint8_t *buf;

	f = fopen(path, "rb");
	if (!f) {
		fprintf(stderr, "Error: cannot open '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	if (fseek(f, 0, SEEK_END) != 0 || (fsize = ftell(f)) < 0) {
		fprintf(stderr, "Error: cannot determine size of '%s'\n", path);
		fclose(f);
		return -1;
	}
	rewind(f);

	if (fsize == 0) {
		fprintf(stderr, "Error: '%s' is empty\n", path);
		fclose(f);
		return -1;
	}

	buf = malloc((size_t)fsize);
	if (!buf) {
		fprintf(stderr, "Error: out of memory\n");
		fclose(f);
		return -1;
	}

	if (fread(buf, 1, (size_t)fsize, f) != (size_t)fsize) {
		fprintf(stderr, "Error: failed to read '%s'\n", path);
		free(buf);
		fclose(f);
		return -1;
	}

	fclose(f);
	*buf_out = buf;
	*len_out = (size_t)fsize;
	return 0;
}

static int write_file(const char *path, const uint8_t *buf, size_t len)
{
	FILE *f;

	f = fopen(path, "wb");
	if (!f) {
		fprintf(stderr, "Error: cannot create '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	if (fwrite(buf, 1, len, f) != len) {
		fprintf(stderr, "Error: failed to write '%s'\n", path);
		fclose(f);
		return -1;
	}

	fclose(f);
	return 0;
}

/* -------------------------------------------------------------------------
 * main
 * ------------------------------------------------------------------------- */

int main(int argc, char *argv[])
{
	int          rc = 0;
	TEEC_Result  res;
	TEEC_Context ctx;
	TEEC_Session sess;
	TEEC_Operation op;
	TEEC_UUID    uuid = TA_DECRYPT_GZIP_UUID;
	uint32_t     err_origin;

	uint8_t *input_buf  = NULL;
	size_t   input_len  = 0;
	uint8_t *output_buf = NULL;
	size_t   output_len = 0;

	if (argc != 3) {
		fprintf(stderr,
			"Usage: %s <encrypted_input_file> <output_gz_file>\n"
			"\n"
			"  <encrypted_input_file>  File produced by "
			"scripts/encrypt_for_ta.py\n"
			"                          "
			"Format: [IV:16 B][HMAC-SHA256:32 B][Ciphertext:N B]\n"
			"  <output_gz_file>        "
			"Destination for the decrypted .gz file\n",
			argv[0]);
		return 1;
	}

	/* ------------------------------------------------------------------
	 * 1. Read the encrypted container from disk
	 * ------------------------------------------------------------------ */
	if (read_file(argv[1], &input_buf, &input_len) != 0) {
		rc = 1;
		goto out_free_input;
	}

	if (input_len < (size_t)(TA_CONTAINER_HDR_SIZE + TA_AES_BLOCK_SIZE)) {
		fprintf(stderr,
			"Error: '%s' is too small to be a valid container "
			"(%zu bytes; minimum %d B)\n",
			argv[1], input_len,
			TA_CONTAINER_HDR_SIZE + TA_AES_BLOCK_SIZE);
		rc = 1;
		goto out_free_input;
	}

	/* ------------------------------------------------------------------
	 * 2. Allocate output buffer
	 *    Upper bound: plaintext ≤ ciphertext_len (PKCS7 padding is at
	 *    least 1 byte, so the actual output is strictly smaller, but we
	 *    allocate conservatively).
	 * ------------------------------------------------------------------ */
	output_len = input_len - TA_CONTAINER_HDR_SIZE;
	output_buf = malloc(output_len);
	if (!output_buf) {
		fprintf(stderr, "Error: out of memory\n");
		rc = 1;
		goto out_free_input;
	}

	/* ------------------------------------------------------------------
	 * 3. Initialise TEE context
	 * ------------------------------------------------------------------ */
	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr,
			"TEEC_InitializeContext failed: 0x%08x\n", res);
		rc = 1;
		goto out_free_output;
	}

	/* ------------------------------------------------------------------
	 * 4. Open session with the TA
	 * ------------------------------------------------------------------ */
	res = TEEC_OpenSession(&ctx, &sess, &uuid,
			       TEEC_LOGIN_PUBLIC, NULL, NULL, &err_origin);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr,
			"TEEC_OpenSession failed: 0x%08x (origin 0x%08x)\n"
			"Make sure the TA is installed in /lib/optee_armtz/ "
			"and tee-supplicant is running.\n",
			res, err_origin);
		rc = 1;
		goto out_ctx;
	}

	/* ------------------------------------------------------------------
	 * 5. Invoke TA_DECRYPT_GZIP_CMD_DECRYPT
	 * ------------------------------------------------------------------ */
	memset(&op, 0, sizeof(op));
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE,
					 TEEC_NONE);
	op.params[0].tmpref.buffer = input_buf;
	op.params[0].tmpref.size   = input_len;
	op.params[1].tmpref.buffer = output_buf;
	op.params[1].tmpref.size   = output_len;

	printf("Sending %zu-byte container to TA for decryption...\n",
	       input_len);

	res = TEEC_InvokeCommand(&sess, TA_DECRYPT_GZIP_CMD_DECRYPT,
				 &op, &err_origin);
	if (res != TEEC_SUCCESS) {
		if (res == TA_TEEC_ERROR_MAC_INVALID) {
			fprintf(stderr,
				"Error: HMAC-SHA256 verification failed.\n"
				"The container may be corrupted or encrypted "
				"with different keys.\n");
		} else {
			fprintf(stderr,
				"TEEC_InvokeCommand failed: 0x%08x "
				"(origin 0x%08x)\n",
				res, err_origin);
		}
		rc = 1;
		goto out_sess;
	}

	/* The TA updates params[1].memref.size to the actual plaintext length */
	output_len = op.params[1].tmpref.size;
	printf("Received %zu bytes of plaintext from TA.\n", output_len);

	/* ------------------------------------------------------------------
	 * 6. Write the decrypted .gz to the output file
	 * ------------------------------------------------------------------ */
	if (write_file(argv[2], output_buf, output_len) != 0) {
		rc = 1;
		goto out_sess;
	}

	printf("Decrypted .gz written to '%s'.\n", argv[2]);

out_sess:
	TEEC_CloseSession(&sess);
out_ctx:
	TEEC_FinalizeContext(&ctx);
out_free_output:
	free(output_buf);
out_free_input:
	free(input_buf);
	return rc;
}
