#include <stdint.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include "headers/includes.h"
#include "headers/util.h"
#include "headers/server.h"

void hexDump(char *desc, void *addr, int len)
{
    int i;
    unsigned char buff[17];
    unsigned char *pc = (unsigned char *)addr;

    if (desc != NULL)
        printf("%s:\n", desc);

    if (len == 0)
    {
        printf("  ZERO LENGTH\n");
        return;
    }
    if (len < 0)
    {
        printf("  NEGATIVE LENGTH: %i\n", len);
        return;
    }

    for (i = 0; i < len; i++)
    {
        if ((i % 16) == 0)
        {
            if (i != 0)
                printf("  %s\n", buff);
            printf("  %04x ", i);
        }

        printf(" %02x", pc[i]);

        if ((pc[i] < 0x20) || (pc[i] > 0x7e))
            buff[i % 16] = '.';
        else
            buff[i % 16] = pc[i];
        buff[(i % 16) + 1] = '\0';
    }

    while ((i % 16) != 0)
    {
        printf("   ");
        i++;
    }

    printf("  %s\n", buff);
}

static BOOL util_send_all(int fd, const char *data, size_t len)
{
    size_t sent = 0;

    while (sent < len)
    {
        ssize_t ret = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (ret > 0)
        {
            sent += (size_t)ret;
            continue;
        }
        if (ret < 0 && errno == EINTR)
            continue;
        if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            struct pollfd pfd;
            int poll_ret;

            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            poll_ret = poll(&pfd, 1, 2000);
            if (poll_ret > 0 && (pfd.revents & POLLOUT))
                continue;
            if (poll_ret < 0 && errno == EINTR)
                continue;
        }
        return FALSE;
    }

    return TRUE;
}

int util_socket_and_bind(struct server *srv)
{
    struct sockaddr_in bind_addr;
    int i, fd, start_addr, flags;
    BOOL bound = FALSE;
    static volatile unsigned int rr = 0;

    if (srv == NULL || srv->bind_addrs == NULL || srv->bind_addrs_len == 0)
        return -1;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1)
        return -1;

    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1)
    {
        close(fd);
        return -1;
    }

    flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
    {
        close(fd);
        return -1;
    }

    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = 0;

    start_addr = (int)(ATOMIC_ADD(&rr, 1u) % srv->bind_addrs_len);
    for (i = 0; i < srv->bind_addrs_len; i++)
    {
        bind_addr.sin_addr.s_addr = srv->bind_addrs[start_addr];
        if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0)
        {
            bound = TRUE;
            break;
        }
        if (++start_addr == srv->bind_addrs_len)
            start_addr = 0;
    }

    if (!bound)
    {
        close(fd);
#ifdef DEBUG
        printf("Failed to bind on any address (errno=%d)\n", errno);
#endif
        return -1;
    }

    return fd;
}

/*
 * Returns the index one past the last matched byte, or -1 when not found.
 * This historical convention is preserved because the loader uses it as a
 * consume count.  Unlike the original implementation, this version restarts
 * cleanly after a partial match (e.g. it finds "aab" in "aaab").
 */
int util_memsearch(const void *buf, int buf_len, const char *mem, int mem_len)
{
    const unsigned char *haystack = (const unsigned char *)buf;
    const unsigned char *needle = (const unsigned char *)mem;
    int i;

    if (haystack == NULL || needle == NULL || buf_len <= 0 || mem_len <= 0 || mem_len > buf_len)
        return -1;

    for (i = 0; i <= buf_len - mem_len; i++)
    {
        if (haystack[i] == needle[0] && memcmp(haystack + i, needle, (size_t)mem_len) == 0)
            return i + mem_len;
    }

    return -1;
}

BOOL util_sockprintf(int fd, const char *fmt, ...)
{
    char buffer[BUFFER_SIZE + 2];
    va_list args;
    int len;

    if (fmt == NULL)
        return FALSE;

    va_start(args, fmt);
    len = vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (len < 0)
        return FALSE;

    if ((size_t)len >= sizeof(buffer))
        len = (int)sizeof(buffer) - 1;

#ifdef DEBUG
    hexDump("TELOUT", buffer, len);
#endif
    return util_send_all(fd, buffer, (size_t)len);
}

char *util_trim(char *str)
{
    char *end;

    if (str == NULL)
        return NULL;

    while (*str != '\0' && isspace((unsigned char)*str))
        str++;

    if (*str == '\0')
        return str;

    end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end))
        end--;

    *(end + 1) = '\0';
    return str;
}

/* Single-quote a string for /bin/sh, replacing ' with the standard '\''. */
BOOL util_shell_quote(const char *in, char *out, size_t out_size)
{
    size_t used = 0;
    const unsigned char *p;

    if (in == NULL || out == NULL || out_size < 3)
        return FALSE;

    out[used++] = '\'';
    for (p = (const unsigned char *)in; *p != '\0'; p++)
    {
        if (*p == '\'')
        {
            if (out_size - used <= 4)
                return FALSE;
            out[used++] = '\'';
            out[used++] = '\\';
            out[used++] = '\'';
            out[used++] = '\'';
        }
        else
        {
            if (out_size - used <= 1)
                return FALSE;
            out[used++] = (char)*p;
        }
    }

    if (out_size - used <= 1)
        return FALSE;
    out[used++] = '\'';
    out[used] = '\0';
    return TRUE;
}
