CC ?= gcc
CFLAGS ?= -O2 -D_GNU_SOURCE -Wall -Wextra -Werror
LDFLAGS ?=

CORE_SRCS := sha256.c crypto.c time_sync.c db.c core.c
DAEMON_SRCS := $(CORE_SRCS) policy.c ubus_api.c main.c

all: accessgated

accessgated: $(DAEMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $(DAEMON_SRCS) $(LDFLAGS) -lsqlite3 -lubus -lubox

clean:
	rm -f accessgated *.o test_accessgate
