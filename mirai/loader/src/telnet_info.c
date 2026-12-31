#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <arpa/inet.h>
#include "headers/includes.h"
#include "headers/telnet_info.h"

static BOOL copy_bounded(char *dst, size_t dst_size, const char *src, size_t src_len)
{
    if (src_len >= dst_size)
        return FALSE;
    memcpy(dst, src, src_len);
    dst[src_len] = '\0';
    return TRUE;
}

BOOL telnet_info_arch_valid(const char *arch)
{
    static const char *const allowed[] = {
        "arm", "arm5n", "arm7", "m68k", "mips", "mpsl", "mps64",
        "ppc", "sh2eb", "sh2el", "sh4", "spc", "x86"
    };
    size_t i;

    if (arch == NULL || arch[0] == '\0')
        return FALSE;
    for (i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++)
    {
        if (strcmp(arch, allowed[i]) == 0)
            return TRUE;
    }
    return FALSE;
}

struct telnet_info *telnet_info_new(const char *user, const char *pass, const char *arch,
                                    ipv4_t addr, port_t port, struct telnet_info *info)
{
    if (info == NULL)
        return NULL;

    memset(info, 0, sizeof(*info));

    if (user != NULL && !copy_bounded(info->user, sizeof(info->user), user, strlen(user)))
        return NULL;
    if (pass != NULL && !copy_bounded(info->pass, sizeof(info->pass), pass, strlen(pass)))
        return NULL;
    if (arch != NULL)
    {
        if (!telnet_info_arch_valid(arch) ||
            !copy_bounded(info->arch, sizeof(info->arch), arch, strlen(arch)))
            return NULL;
    }

    info->addr = addr;
    info->port = port;
    info->has_auth = (user != NULL || pass != NULL) ? TRUE : FALSE;
    info->has_arch = (arch != NULL) ? TRUE : FALSE;

    return info;
}

/* Format: ip:port user:pass [arch] */
struct telnet_info *telnet_info_parse(char *str, struct telnet_info *out)
{
    const char *p, *tok1, *tok2, *tok3;
    size_t tok1_len, tok2_len, tok3_len = 0;
    const char *colon;
    char ipbuf[INET_ADDRSTRLEN];
    char portbuf[6];
    char userbuf[sizeof(out->user)];
    char passbuf[sizeof(out->pass)];
    char archbuf[sizeof(out->arch)];
    const char *user = NULL, *pass = NULL, *arch = NULL;
    unsigned int port = 0;
    size_t i, host_len, port_len, user_len, pass_len;
    struct in_addr addr;

    if (str == NULL || out == NULL)
        return NULL;

    p = str;
    while (*p != '\0' && isspace((unsigned char)*p))
        p++;
    if (*p == '\0')
        return NULL;

    tok1 = p;
    while (*p != '\0' && !isspace((unsigned char)*p))
        p++;
    tok1_len = (size_t)(p - tok1);
    while (*p != '\0' && isspace((unsigned char)*p))
        p++;
    if (*p == '\0')
        return NULL;

    tok2 = p;
    while (*p != '\0' && !isspace((unsigned char)*p))
        p++;
    tok2_len = (size_t)(p - tok2);
    while (*p != '\0' && isspace((unsigned char)*p))
        p++;
    if (*p != '\0')
    {
        tok3 = p;
        while (*p != '\0' && !isspace((unsigned char)*p))
            p++;
        tok3_len = (size_t)(p - tok3);
    }

    /* Split the first token into a strict dotted-quad IPv4 and a TCP port. */
    colon = memchr(tok1, ':', tok1_len);
    if (colon == NULL)
        return NULL;
    host_len = (size_t)(colon - tok1);
    port_len = tok1_len - host_len - 1;
    if (host_len == 0 || host_len >= sizeof(ipbuf) || port_len == 0 || port_len >= sizeof(portbuf))
        return NULL;
    for (i = host_len + 1; i < tok1_len; i++)
    {
        if (!isdigit((unsigned char)tok1[i]))
            return NULL;
    }

    memcpy(ipbuf, tok1, host_len);
    ipbuf[host_len] = '\0';
    memcpy(portbuf, colon + 1, port_len);
    portbuf[port_len] = '\0';
    if (inet_pton(AF_INET, ipbuf, &addr) != 1)
        return NULL;

    for (i = 0; i < port_len; i++)
    {
        port = port * 10u + (unsigned int)(portbuf[i] - '0');
        if (port > 65535u)
            return NULL;
    }
    if (port == 0)
        return NULL;

    /* Handle the "no credentials" marker, otherwise split user:pass once. */
    if (tok2_len == 1 && tok2[0] == '?')
    {
        user = NULL;
        pass = NULL;
    }
    else
    {
        colon = memchr(tok2, ':', tok2_len);
        if (colon == NULL)
        {
            user_len = tok2_len;
            pass_len = 0;
        }
        else
        {
            user_len = (size_t)(colon - tok2);
            pass_len = tok2_len - user_len - 1;
        }
        if (user_len >= sizeof(userbuf) || pass_len >= sizeof(passbuf))
            return NULL;
        memcpy(userbuf, tok2, user_len);
        userbuf[user_len] = '\0';
        if (pass_len > 0)
            memcpy(passbuf, colon + 1, pass_len);
        passbuf[pass_len] = '\0';
        user = userbuf;
        pass = passbuf;
    }

    if (tok3_len > 0)
    {
        if (tok3_len >= sizeof(archbuf))
            return NULL;
        memcpy(archbuf, tok3, tok3_len);
        archbuf[tok3_len] = '\0';
        arch = archbuf; /* validated and copied by telnet_info_new */
    }

    memset(out, 0, sizeof(*out));
    if (telnet_info_new(user, pass, arch, addr.s_addr, htons((uint16_t)port), out) == NULL)
        return NULL;
    return out;
}
