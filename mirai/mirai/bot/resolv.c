#define _GNU_SOURCE

#ifdef DEBUG
#include <stdio.h>
#endif
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/select.h>
#include <errno.h>

#include "includes.h"
#include "resolv.h"
#include "util.h"
#include "rand.h"
#include "protocol.h"

#define RESOLV_MAX_NAME 255

/* Encode a dotted domain into DNS wire format in dst (dst_size bytes).
 * Returns encoded length (including the final root label) or -1 on a malformed
 * or over-long name. Never writes outside dst. */
static int resolv_encode_name(char *dst, size_t dst_size, const char *src)
{
    size_t src_len, i;
    size_t out = 1;      /* dst[0] is the first label length placeholder */
    size_t label_start = 1;
    size_t label_len = 0;

    if (dst == NULL || src == NULL || dst_size < 2)
        return -1;
    src_len = strlen(src);
    if (src_len == 0 || src_len > 253)
        return -1;
    dst[0] = 0;

    for (i = 0; i <= src_len; i++)
    {
        char c = (i < src_len) ? src[i] : 0;

        if (c == '.' || c == 0)
        {
            if (label_len == 0 || label_len > 63)
                return -1;
            dst[label_start - 1] = (char)label_len;
            if (c == 0)
            {
                if (out + 1 > dst_size || out + 1 > RESOLV_MAX_NAME)
                    return -1;
                dst[out++] = 0;
                return (int)out;
            }
            if (out + 1 >= dst_size || out + 1 > RESOLV_MAX_NAME)
                return -1;
            dst[out++] = 0; /* placeholder for the next label length */
            label_start = out;
            label_len = 0;
        }
        else
        {
            if (out + 1 >= dst_size || out + 1 > RESOLV_MAX_NAME || label_len >= 63)
                return -1;
            dst[out++] = c;
            label_len++;
        }
    }

    return -1;
}

void resolv_domain_to_hostname(char *dst_hostname, char *src_domain)
{
    char tmp[RESOLV_MAX_NAME + 1];

    if (dst_hostname == NULL)
        return;
    if (resolv_encode_name(tmp, sizeof (tmp), src_domain) < 0)
    {
        dst_hostname[0] = 0;
        return;
    }
    memcpy(dst_hostname, tmp, strlen(tmp) + 1);
}

/* Skip a (possibly compressed) DNS name at buf[off]. On success stores the
 * offset just past the name (in the original stream) in *next. Compression
 * pointers are bounds checked and jump chains are limited. */
static int resolv_skip_name(const uint8_t *buf, int buflen, int off, int *next)
{
    int cur = off;
    int end = -1;
    int jumps = 0;

    if (buf == NULL || off < 0 || off >= buflen)
        return 0;

    for (;;)
    {
        uint8_t len;

        if (cur < 0 || cur >= buflen)
            return 0;
        len = buf[cur];

        if (len == 0)
        {
            if (end < 0)
                end = cur + 1;
            break;
        }
        if ((len & 0xC0) == 0xC0)
        {
            uint16_t ptr;

            if (cur + 1 >= buflen)
                return 0;
            ptr = (uint16_t)(((uint16_t)(len & 0x3F) << 8) | buf[cur + 1]);
            if (end < 0)
                end = cur + 2;
            if (ptr >= (uint16_t)buflen)
                return 0;
            if (++jumps > 16)
                return 0;
            cur = (int)ptr;
            continue;
        }
        if ((len & 0xC0) != 0)
            return 0; /* reserved label type */
        if (cur + 1 + (int)len > buflen)
            return 0;
        cur += 1 + (int)len;
    }

    if (next != NULL)
        *next = end;
    return 1;
}

struct resolv_entries *resolv_lookup(char *domain)
{
    struct resolv_entries *entries;
    uint8_t query[512];
    uint8_t response[2048];
    struct dnshdr *dnsh;
    struct dns_question *dnst;
    struct sockaddr_in addr;
    char *qname;
    int qname_len, query_len;
    int tries = 0, fd = -1;
    uint16_t dns_id;

    entries = calloc(1, sizeof (struct resolv_entries));
    if (entries == NULL)
        return NULL;

    memset(query, 0, sizeof (query));
    memset(response, 0, sizeof (response));
    memset(&addr, 0, sizeof (addr));

    dnsh = (struct dnshdr *)query;
    qname = (char *)(dnsh + 1);
    qname_len = resolv_encode_name(qname,
                                   sizeof (query) - sizeof (struct dnshdr) - sizeof (struct dns_question),
                                   domain);
    if (qname_len < 0)
    {
        free(entries);
        return NULL;
    }
    dnst = (struct dns_question *)(qname + qname_len);
    query_len = (int)sizeof (struct dnshdr) + qname_len + (int)sizeof (struct dns_question);

    dns_id = (uint16_t)(rand_next() % 0xffff);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INET_ADDR(8,8,8,8);
    addr.sin_port = htons(53);

    dnsh->id = dns_id;
    dnsh->opts = htons(1 << 8); // Recursion desired
    dnsh->qdcount = htons(1);
    dnst->qtype = htons(PROTO_DNS_QTYPE_A);
    dnst->qclass = htons(PROTO_DNS_QCLASS_IP);

    while (tries++ < 5)
    {
        fd_set fdset;
        struct timeval timeo;
        int nfds;

        if (fd != -1)
        {
            close(fd);
            fd = -1;
        }
        if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) == -1)
        {
#ifdef DEBUG
            printf("[resolv] Failed to create socket\n");
#endif
            sleep(1);
            continue;
        }

        if (connect(fd, (struct sockaddr *)&addr, sizeof (addr)) == -1)
        {
#ifdef DEBUG
            printf("[resolv] Failed to call connect on udp socket\n");
#endif
            sleep(1);
            continue;
        }

        if (send(fd, query, (size_t)query_len, MSG_NOSIGNAL) != query_len)
        {
#ifdef DEBUG
            printf("[resolv] Failed to send packet: %d\n", errno);
#endif
            sleep(1);
            continue;
        }

        {
            int flags = fcntl(fd, F_GETFL, 0);
            if (flags != -1)
                (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }

        FD_ZERO(&fdset);
        FD_SET(fd, &fdset);
        timeo.tv_sec = 5;
        timeo.tv_usec = 0;
        nfds = select(fd + 1, &fdset, NULL, NULL, &timeo);

        if (nfds == -1)
        {
#ifdef DEBUG
            printf("[resolv] select() failed\n");
#endif
            if (errno == EINTR)
                continue;
            break;
        }
        else if (nfds == 0)
        {
#ifdef DEBUG
            printf("[resolv] Couldn't resolve %s in time. %d tr%s\n", domain, tries, tries == 1 ? "y" : "ies");
#endif
            continue;
        }
        else if (FD_ISSET(fd, &fdset))
        {
            int ret = (int)recvfrom(fd, response, sizeof (response), MSG_NOSIGNAL, NULL, NULL);
            int off, next;
            uint16_t hdr_id, hdr_ancount, hdr_qdcount;
            unsigned int ancount, qdcount;

            if (ret < (int)sizeof (struct dnshdr))
                continue;

            memcpy(&hdr_id, response + 0, sizeof (hdr_id));
            memcpy(&hdr_qdcount, response + 4, sizeof (hdr_qdcount));
            memcpy(&hdr_ancount, response + 6, sizeof (hdr_ancount));

            if (hdr_id != dns_id)
                continue;

            qdcount = ntohs(hdr_qdcount);
            ancount = ntohs(hdr_ancount);
            if (ancount == 0)
                continue;

            off = (int)sizeof (struct dnshdr);
            if (qdcount > 8) /* our query has one question */
                continue;

            while (qdcount-- > 0)
            {
                if (!resolv_skip_name(response, ret, off, &next) || next + 4 > ret)
                {
                    off = -1;
                    break;
                }
                off = next + 4;
            }
            if (off < 0)
                continue;

            while (ancount-- > 0)
            {
                uint16_t type, _class, data_len;

                if (!resolv_skip_name(response, ret, off, &next))
                    break;
                off = next;
                if (off + 10 > ret)
                    break;

                memcpy(&type, response + off + 0, sizeof (type));
                memcpy(&_class, response + off + 2, sizeof (_class));
                memcpy(&data_len, response + off + 8, sizeof (data_len));
                off += 10;
                type = ntohs(type);
                _class = ntohs(_class);
                data_len = ntohs(data_len);

                if (off + (int)data_len > ret)
                    break;

                if (type == PROTO_DNS_QTYPE_A && _class == PROTO_DNS_QCLASS_IP && data_len == 4)
                {
                    ipv4_t found;
                    ipv4_t *grown;

                    memcpy(&found, response + off, sizeof (found));
                    if (entries->addrs_len < 255)
                    {
                        grown = realloc(entries->addrs,
                                        ((size_t)entries->addrs_len + 1) * sizeof (ipv4_t));
                        if (grown == NULL)
                            break;
                        entries->addrs = grown;
                        entries->addrs[entries->addrs_len++] = found;
#ifdef DEBUG
                        printf("[resolv] Found IP address: %08x\n", found);
#endif
                    }
                }
                off += (int)data_len;
            }
        }

        break;
    }

    if (fd != -1)
        close(fd);

#ifdef DEBUG
    printf("Resolved %s to %d IPv4 addresses\n", domain, (int)entries->addrs_len);
#endif

    if (entries->addrs_len > 0)
        return entries;

    resolv_entries_free(entries);
    return NULL;
}

void resolv_entries_free(struct resolv_entries *entries)
{
    if (entries == NULL)
        return;
    free(entries->addrs);
    free(entries);
}
