#pragma once

#include "includes.h"

#define KILLER_MIN_PID              400
#define KILLER_RESTART_SCAN_TIME    600

#define KILLER_REBIND_TELNET
// #define KILLER_REBIND_SSH
// #define KILLER_REBIND_HTTP

void killer_init(void);
void killer_kill(void);
BOOL killer_kill_by_port(port_t);
