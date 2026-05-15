# SPDX-License-Identifier: BSD-2-Clause
#
# decrypt_gzip/Makefile — Top-level build orchestration
#
# Builds both the Trusted Application (TA) and the Client Application (CA).
#
# Prerequisites:
#   TA build:   export TA_DEV_KIT_DIR=/path/to/optee_os/out/arm/export-ta_<arch>
#   Host build: libteec development headers/library accessible via pkg-config
#               or via TEEC_CFLAGS / TEEC_LDFLAGS environment variables.
#
# Targets:
#   all    — build TA and CA  (default)
#   ta     — build only the Trusted Application
#   host   — build only the Client Application
#   clean  — remove all build artifacts

.PHONY: all ta host clean

all: ta host

ta:
	$(MAKE) -C ta

host:
	$(MAKE) -C host

clean:
	$(MAKE) -C ta   clean
	$(MAKE) -C host clean
