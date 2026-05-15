# SPDX-License-Identifier: BSD-2-Clause

# Add the shared include directory so decrypt_gzip_ta.h is found.
global-incdirs-y += ../include

# TA source files
srcs-y += decrypt_gzip_ta.c
