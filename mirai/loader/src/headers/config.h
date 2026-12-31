#pragma once

/*
 * Compile-time configuration for the loader.
 *
 * All network defaults are loopback-only so a fresh lab build cannot probe or
 * download from the public Internet by accident.  Override the macros on the
 * compiler command line for an isolated lab network.
 *
 *   MIRAI_LOADER_ADDR        IPv4 literal used in wget URLs (default 127.0.0.1)
 *   MIRAI_LOADER_PORT        TCP port used in wget URLs (default 8080)
 *   MIRAI_LOADER_TFTP_ADDR   IPv4 literal passed to tftp (default ADDR)
 *   MIRAI_LOADER_BIND_ADDR   IPv4 literal for outgoing sockets (default 127.0.0.1)
 *   MIRAI_LOADER_MAX_OPEN    maximum in-flight telnet sessions (default 1024)
 *   MIRAI_LOADER_WORKERS     epoll workers, 0 = auto (default 0, capped at 32)
 *   MIRAI_LOADER_TIMEOUT     default per-state timeout in seconds (default 10)
 *   MIRAI_LOADER_BINS_DIR    default directory for dlr.* binaries (default bins)
 */

#ifndef MIRAI_LOADER_ADDR
#define MIRAI_LOADER_ADDR "127.0.0.1"
#endif

#ifndef MIRAI_LOADER_PORT
#define MIRAI_LOADER_PORT 8080
#endif

#ifndef MIRAI_LOADER_BIND_ADDR
#define MIRAI_LOADER_BIND_ADDR "127.0.0.1"
#endif

#ifndef MIRAI_LOADER_TFTP_ADDR
#define MIRAI_LOADER_TFTP_ADDR MIRAI_LOADER_ADDR
#endif

#ifndef MIRAI_LOADER_MAX_OPEN
#define MIRAI_LOADER_MAX_OPEN 1024
#endif

#ifndef MIRAI_LOADER_WORKERS
#define MIRAI_LOADER_WORKERS 0
#endif

#ifndef MIRAI_LOADER_TIMEOUT
#define MIRAI_LOADER_TIMEOUT 10
#endif

#ifndef MIRAI_LOADER_BINS_DIR
#define MIRAI_LOADER_BINS_DIR "bins"
#endif

#define MIRAI_LOADER_MAX_WORKERS 32
#define MIRAI_LOADER_MAX_OPEN_CAP 4096

#if (MIRAI_LOADER_PORT) < 1 || (MIRAI_LOADER_PORT) > 65535
#error "MIRAI_LOADER_PORT must be in the range 1..65535"
#endif

#if (MIRAI_LOADER_TIMEOUT) < 1 || (MIRAI_LOADER_TIMEOUT) > 600
#error "MIRAI_LOADER_TIMEOUT must be in the range 1..600"
#endif

#if (MIRAI_LOADER_WORKERS) < 0 || (MIRAI_LOADER_WORKERS) > MIRAI_LOADER_MAX_WORKERS
#error "MIRAI_LOADER_WORKERS must be 0..32"
#endif

#if (MIRAI_LOADER_MAX_OPEN) < 1 || (MIRAI_LOADER_MAX_OPEN) > MIRAI_LOADER_MAX_OPEN_CAP
#error "MIRAI_LOADER_MAX_OPEN must be in the range 1..4096"
#endif
