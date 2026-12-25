# Makefile for hi3861d & hi3861ctl
CROSS_COMPILE ?=
CC := $(CROSS_COMPILE)gcc
CFLAGS += -std=c99 -O2 -Wall -Wextra -Wno-unused-parameter -static -s
LDFLAGS +=

BINARIES = hi3861d hi3861ctl

# STANDBY=1: battery build; hi3861d accepts STANDBY (0x03). Without it the
# command is not compiled in.
ifeq ($(STANDBY),1)
override CPPFLAGS += -DHI3861D_STANDBY
endif

.PHONY: all clean test

all: $(BINARIES)

hi3861d: hi3861d.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS)

hi3861ctl: hi3861ctl.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

test: hi3861d
	./hi3861d -T

clean:
	rm -f $(BINARIES) *.o