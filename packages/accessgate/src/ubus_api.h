#ifndef AG_UBUS_API_H
#define AG_UBUS_API_H

#include "core.h"
#include <libubus.h>

int ag_ubus_init(struct ubus_context *ctx, struct ag_core *core);
void ag_ubus_cleanup(void);

#endif
