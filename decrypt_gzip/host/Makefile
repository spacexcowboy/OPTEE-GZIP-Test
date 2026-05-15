# SPDX-License-Identifier: BSD-2-Clause
#
# host/Makefile — Build the decrypt_gzip Client Application (CA)
#
# The CA links against libteec (the OP-TEE client library).  On a typical
# OP-TEE target filesystem libteec is already installed; pkg-config is used
# to locate it.  If pkg-config is not available, set TEEC_CFLAGS and
# TEEC_LDFLAGS manually, e.g.:
#
#   make TEEC_CFLAGS="-I/usr/include/optee" TEEC_LDFLAGS="-lteec"
#
# Cross-compilation:
#   export CROSS_COMPILE=aarch64-linux-gnu-
#   make -C host

CC      ?= $(CROSS_COMPILE)gcc
BINARY  := decrypt_gzip
SRCS    := main.c
OBJS    := $(SRCS:.c=.o)

TEEC_CFLAGS  := $(shell pkg-config --cflags libteec 2>/dev/null || \
                        echo "-I/usr/include/optee")
TEEC_LDFLAGS := $(shell pkg-config --libs   libteec 2>/dev/null || \
                        echo "-lteec")

CFLAGS  += -Wall -Wextra -Wno-unused-parameter
CFLAGS  += -I../include
CFLAGS  += $(TEEC_CFLAGS)

LDFLAGS += $(TEEC_LDFLAGS)

.PHONY: all clean

all: $(BINARY)

$(BINARY): $(OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(BINARY) $(OBJS)
