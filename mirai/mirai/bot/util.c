#define _GNU_SOURCE

#ifdef DEBUG
#include <stdio.h>
#endif
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <sys/socket.h>

#include "includes.h"
#include "util.h"
#include "table.h"

int util_strlen(char *str)
{
    return (int)strlen(str);
}

BOOL util_strncmp(char *str1, char *str2, int len)
{
    size_t l1 = strlen(str1), l2 = strlen(str2);

    if (len < 0 || l1 < (size_t)len || l2 < (size_t)len)
        return FALSE;

    return memcmp(str1, str2, (size_t)len) == 0 ? TRUE : FALSE;
}

BOOL util_strcmp(char *str1, char *str2)
{
    return strcmp(str1, str2) == 0 ? TRUE : FALSE;
}

int util_strcpy(char *dst, char *src)
{
    size_t l = strlen(src);

    memcpy(dst, src, l + 1);
    return (int)l;
}

void util_memcpy(void *dst, void *src, int len)
{
    if (len > 0)
        memcpy(dst, src, (size_t)len);
}

void util_zero(void *buf, int len)
{
    if (len > 0)
        memset(buf, 0, (size_t)len);
}

int util_atoi(char *str, int base)
{
    long value;
    char *end = NULL;

    if (str == NULL)
        return 0;
    if (base != 0 && (base < 2 || base > 36))
        return 0;

    errno = 0;
    value = strtol(str, &end, base);
    if (end == str)
        return 0;
    return (int)value;
}

char *util_itoa(int value, int radix, char *string)
{
    if (string == NULL)
        return NULL;

    if (radix < 2 || radix > 36)
    {
        string[0] = 0;
        return string;
    }

    if (value != 0)
    {
        char scratch[34];
        int neg;
        int offset;
        int c;
        unsigned int accum;

        offset = 32;
        scratch[33] = 0;

        if (radix == 10 && value < 0)
        {
            neg = 1;
            /* The unsigned subtraction avoids signed overflow at INT_MIN. */
            accum = 0u - (unsigned int)value;
        }
        else
        {
            neg = 0;
            accum = (unsigned int)value;
        }

        while (accum)
        {
            c = (int)(accum % (unsigned int)radix);
            if (c < 10)
                c += '0';
            else
                c += 'A' - 10;

            scratch[offset] = (char)c;
            accum /= (unsigned int)radix;
            offset--;
        }

        if (neg)
            scratch[offset] = '-';
        else
            offset++;

        util_strcpy(string, &scratch[offset]);
    }
    else
    {
        string[0] = '0';
        string[1] = 0;
    }

    return string;
}

int util_memsearch(char *buf, int buf_len, char *mem, int mem_len)
{
    int i;

    if (buf == NULL || mem == NULL || mem_len <= 0 || buf_len < mem_len)
        return -1;

    for (i = 0; i <= buf_len - mem_len; i++)
    {
        if (memcmp(buf + i, mem, (size_t)mem_len) == 0)
            return i + mem_len; /* position just past the match */
    }

    return -1;
}

int util_stristr(char *haystack, int haystack_len, char *str)
{
    int str_len, i, j;

    if (haystack == NULL || str == NULL)
        return -1;
    str_len = util_strlen(str);
    if (haystack_len <= 0 || str_len <= 0 || str_len > haystack_len)
        return -1;

    for (i = 0; i <= haystack_len - str_len; i++)
    {
        for (j = 0; j < str_len; j++)
        {
            unsigned char a = (unsigned char)haystack[i + j];
            unsigned char b = (unsigned char)str[j];

            if (a >= 'A' && a <= 'Z')
                a |= 0x60;
            if (b >= 'A' && b <= 'Z')
                b |= 0x60;
            if (a != b)
                break;
        }
        if (j == str_len)
            return i + str_len;
    }

    return -1;
}

ipv4_t util_local_addr(void)
{
    int fd;
    struct sockaddr_in addr;
    socklen_t addr_len = sizeof (addr);

    memset(&addr, 0, sizeof (addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INET_ADDR(8,8,8,8);
    addr.sin_port = htons(53);

    if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) == -1)
        return htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&addr, sizeof (addr)) == -1 ||
        getsockname(fd, (struct sockaddr *)&addr, &addr_len) == -1)
    {
        close(fd);
        return htonl(INADDR_LOOPBACK);
    }

    close(fd);
    return addr.sin_addr.s_addr != 0 ? addr.sin_addr.s_addr : htonl(INADDR_LOOPBACK);
}

char *util_fdgets(char *buffer, int buffer_size, int fd)
{
    int total = 0;

    if (buffer == NULL || buffer_size <= 0)
        return NULL;

    while (total < buffer_size - 1)
    {
        char c = 0;
        ssize_t got = read(fd, &c, 1);

        if (got == 1)
        {
            buffer[total++] = c;
            if (c == '\n')
                break;
        }
        else if (got == -1 && errno == EINTR)
            continue;
        else
            break;
    }

    buffer[total] = '\0';
    return total == 0 ? NULL : buffer;
}

int util_send_all(int fd, const void *buf, size_t len)
{
    const char *p = (const char *)buf;
    size_t sent = 0;
    int spins = 0;

    while (sent < len)
    {
        ssize_t r = send(fd, p + sent, len - sent, MSG_NOSIGNAL);

        if (r > 0)
        {
            sent += (size_t)r;
            spins = 0;
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            struct pollfd pfd;

            if (++spins > 50)
                return -1;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            (void)poll(&pfd, 1, 20);
            continue;
        }
        return -1;
    }

    return 0;
}
