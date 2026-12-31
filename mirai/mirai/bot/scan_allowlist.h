#pragma once

/*
 * Scanner destination allowlist (shared by scanner.c and the unit test).
 *
 * MIRAI_SCAN_CIDRS is a comma-separated list of up to 8 IPv4 CIDRs
 * (prefix length 1..32). Spaces and tabs around each CIDR are ignored;
 * anything else outside this grammar is invalid. When the variable is unset,
 * only loopback (127.0.0.0/8) may be scanned. When it is set but empty,
 * oversized or malformed, the allowlist ends up empty (fail closed).
 *
 * A CIDR with network 0.0.0.0 is rejected: it can only yield the unspecified
 * address or "this network" destinations. Host bits are masked off when the
 * range is parsed, so every generated address is inside the declared prefix.
 *
 * This header is intentionally self-contained (no includes.h / BOOL, no
 * platform socket headers) so the unit test can build and run on any host.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef SCAN_ALLOW_MAX_RANGES
#define SCAN_ALLOW_MAX_RANGES 8
#endif

struct scan_allow_range {
    uint32_t network; /* host byte order, host bits zero */
    uint32_t mask;    /* host byte order */
};

static struct scan_allow_range scan_allow[SCAN_ALLOW_MAX_RANGES];
static int scan_allow_len = 0;

static void scan_allow_reset(void)
{
    scan_allow_len = 0;
    memset(scan_allow, 0, sizeof (scan_allow));
}

static uint32_t scan_allow_bswap32(uint32_t v)
{
    return ((v & 0x000000ffu) << 24) | ((v & 0x0000ff00u) << 8) |
           ((v & 0x00ff0000u) >> 8) | ((v & 0xff000000u) >> 24);
}

static int scan_allow_is_little_endian(void)
{
    const uint16_t probe = 1;
    return *(const uint8_t *)&probe == 1;
}

static uint32_t scan_allow_ntohl(uint32_t v)
{
    return scan_allow_is_little_endian() ? scan_allow_bswap32(v) : v;
}

static uint32_t scan_allow_htonl(uint32_t v)
{
    return scan_allow_ntohl(v);
}

/* Strict dotted-quad parser: exactly four decimal octets, 0..255, at most
 * three digits each. Produces a host-order 32-bit address. */
static int scan_allow_parse_ipv4(const char *s, size_t len, uint32_t *out)
{
    uint32_t value = 0;
    size_t i = 0;
    int part;

    for (part = 0; part < 4; part++)
    {
        uint32_t octet = 0;
        int digits = 0;

        if (i >= len || s[i] < '0' || s[i] > '9')
            return 0;
        while (i < len && s[i] >= '0' && s[i] <= '9')
        {
            octet = octet * 10 + (uint32_t)(s[i] - '0');
            if (octet > 255 || ++digits > 3)
                return 0;
            i++;
        }
        value = (value << 8) | octet;
        if (part < 3)
        {
            if (i >= len || s[i] != '.')
                return 0;
            i++;
        }
    }
    if (i != len)
        return 0;
    *out = value;
    return 1;
}

/* Parse exactly one token: dotted-quad IPv4 "/" decimal prefix (1..32). */
static int scan_allow_parse(const char *start, size_t len, struct scan_allow_range *out)
{
    const char *slash = NULL;
    uint32_t parsed_host = 0;
    uint32_t prefix = 0;
    size_t i, host_len, prefix_len;
    uint32_t mask;

    if (start == NULL || out == NULL || len == 0)
        return 0;

    for (i = 0; i < len; i++)
    {
        if (start[i] == '/')
        {
            if (slash != NULL)
                return 0;
            slash = start + i;
        }
    }
    if (slash == NULL)
        return 0;

    host_len = (size_t)(slash - start);
    prefix_len = len - host_len - 1;
    if (host_len == 0 || host_len > 15 || prefix_len == 0 || prefix_len > 2)
        return 0;

    for (i = 0; i < prefix_len; i++)
    {
        char c = slash[1 + i];

        if (c < '0' || c > '9')
            return 0;
        prefix = prefix * 10 + (uint32_t)(c - '0');
    }
    /* /0 would silently authorize the entire Internet; require an explicit
     * non-trivial prefix. /32 is a single host. */
    if (prefix < 1 || prefix > 32)
        return 0;
    if (!scan_allow_parse_ipv4(start, host_len, &parsed_host))
        return 0;

    mask = 0xffffffffu << (32 - prefix);
    out->mask = mask;
    out->network = parsed_host & mask;
    /* 0.0.0.0/N can never produce a useful destination. */
    if (out->network == 0)
        return 0;
    return 1;
}

/*
 * Load an allowlist from a MIRAI_SCAN_CIDRS-style string. env == NULL means
 * "variable unset" and selects the loopback default. Returns 1 on success and
 * 0 on any error; on error the allowlist is left empty (fail closed).
 */
static int scan_allow_load(const char *env)
{
    const char *p;

    scan_allow_len = 0;
    if (env == NULL)
    {
        if (scan_allow_parse("127.0.0.0/8", 11, &scan_allow[0]))
            scan_allow_len = 1;
        return scan_allow_len == 1;
    }

    p = env;
    for (;;)
    {
        const char *start, *end;

        while (*p == ' ' || *p == '\t')
            p++;
        start = p;
        while (*p != '\0' && *p != ',')
            p++;
        end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;

        if (end == start || scan_allow_len >= SCAN_ALLOW_MAX_RANGES ||
            !scan_allow_parse(start, (size_t)(end - start), &scan_allow[scan_allow_len]))
        {
            scan_allow_len = 0;
            return 0;
        }
        scan_allow_len++;

        if (*p == '\0')
            break;
        p++; /* skip comma; a trailing comma produces an empty token and fails */
    }
    return scan_allow_len > 0;
}

/* addr is in network byte order (the scanner's ipv4_t convention). */
static int scan_allow_contains(uint32_t addr_netorder)
{
    uint32_t host_addr = scan_allow_ntohl(addr_netorder);
    int i;

    for (i = 0; i < scan_allow_len; i++)
    {
        if ((host_addr & scan_allow[i].mask) == scan_allow[i].network)
            return 1;
    }
    return 0;
}

/*
 * Pick an address from the allowlist using two caller-supplied random words
 * (r1 selects a range, r2 supplies host bits). Host bits above the prefix are
 * masked to zero, so the result is always inside the chosen range. Returns 0
 * (network order) when no range is loaded or the address is unspecified.
 */
static uint32_t scan_allow_random(uint32_t r1, uint32_t r2)
{
    int idx;
    uint32_t host_mask, address;

    if (scan_allow_len <= 0)
        return 0;
    idx = (int)(r1 % (uint32_t)scan_allow_len);
    host_mask = ~scan_allow[idx].mask;
    address = scan_allow[idx].network | (r2 & host_mask);
    if (address == 0)
        return 0;
    return scan_allow_htonl(address);
}
