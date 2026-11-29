CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror
LDFLAGS ?=

CORE_SRCS := sha256.c crypto.c time_sync.c db.c core.c
DAEMON_SRCS := $(CORE_SRCS) policy.c ubus_api.c main.c

all: accessgated

accessgated: $(DAEMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $(DAEMON_SRCS) $(LDFLAGS) -lsqlite3 -lubus -lubox -lblobmsg_json

clean:
	rm -f accessgated *.o test_accessgate
