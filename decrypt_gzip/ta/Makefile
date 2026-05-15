# SPDX-License-Identifier: BSD-2-Clause
#
# ta/Makefile — Build the decrypt_gzip Trusted Application
#
# Prerequisite:
#   Export TA_DEV_KIT_DIR to the directory produced by
#   "make export-ta_<arch>" in the optee_os build, e.g.:
#
#       export TA_DEV_KIT_DIR=/path/to/optee_os/out/arm/export-ta_arm64
#
# Then run:
#       make -C ta
#
# The resulting signed TA binary is:
#       ta/a6f79e8d-0b2c-4315-9c8e-7d4b2f6a1e3c.ta
#
# Copy it to /lib/optee_armtz/ on the target before running the CA.

# Emit a clear diagnostic if TA_DEV_KIT_DIR is not set before including
# the dev-kit rules (the -include below will fail silently otherwise).
ifeq ($(TA_DEV_KIT_DIR),)
$(error TA_DEV_KIT_DIR is not set. \
        Export it before running make, e.g.: \
        export TA_DEV_KIT_DIR=/path/to/optee_os/out/arm/export-ta_arm64)
endif

# TA debug log level (0=quiet … 4=verbose).  Override on the command line.
CFG_TEE_TA_LOG_LEVEL ?= 3

# The BINARY name IS the TA UUID — do not change without updating
# TA_DECRYPT_GZIP_UUID in include/decrypt_gzip_ta.h as well.
BINARY = a6f79e8d-0b2c-4315-9c8e-7d4b2f6a1e3c

-include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk
