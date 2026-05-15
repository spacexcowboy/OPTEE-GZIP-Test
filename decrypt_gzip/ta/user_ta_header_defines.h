/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * user_ta_header_defines.h
 *
 * TA metadata consumed by the OP-TEE TA dev-kit to generate the TA binary
 * header (ta_header.c / ta_header.S).  Every Trusted Application needs this
 * file in its source tree.
 */

#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include "decrypt_gzip_ta.h"

/* UUID — must match the BINARY name in ta/Makefile */
#define TA_UUID                 TA_DECRYPT_GZIP_UUID

/* TA property strings exposed through the GP property access API */
#define TA_CURRENT_TA_EXT_PROPERTIES \
	{ "gp.ta.description", USER_TA_PROP_TYPE_STRING, \
	  "Decrypt GZIP TA – AES-128-CBC + HMAC-SHA256 example" }, \
	{ "gp.ta.version", USER_TA_PROP_TYPE_U32, \
	  &(const uint32_t){ 0x00000001 } }

/*
 * Memory layout for the TA instance.
 *
 * STACK_SIZE: 4 KiB is ample for the crypto operations performed here.
 * DATA_SIZE:  Heap used by TEE_Malloc inside the TA (if any).  The TEE
 *             Internal Core API operations below use only stack-allocated
 *             handles, so 128 KiB is intentionally generous.
 */
#define TA_STACK_SIZE   (4 * 1024)
#define TA_DATA_SIZE    (128 * 1024)

/*
 * TA_FLAGS:
 *   0 — no special flags required.
 *       Multi-session is allowed but sessions share no state.
 */
#define TA_FLAGS        0

#endif /* USER_TA_HEADER_DEFINES_H */
