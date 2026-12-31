#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <limits.h>
#include <arpa/inet.h>

static const uint32_t table_key = 0xdeadbeefu;

static int parse_uint(const char *text, uint64_t max, uint64_t *out)
{
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || *text == '\0' || *text == '-')
        return 0;
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value > max)
        return 0;
    *out = (uint64_t)value;
    return 1;
}

static void xor_encode(unsigned char *buf, size_t len)
{
    uint8_t k1 = (uint8_t)(table_key & 0xffu);
    uint8_t k2 = (uint8_t)((table_key >> 8) & 0xffu);
    uint8_t k3 = (uint8_t)((table_key >> 16) & 0xffu);
    uint8_t k4 = (uint8_t)((table_key >> 24) & 0xffu);
    size_t i;

    for (i = 0; i < len; i++)
        buf[i] = (unsigned char)(buf[i] ^ k1 ^ k2 ^ k3 ^ k4);
}

int main(int argc, char **args)
{
    unsigned char *data = NULL;
    size_t len = 0, i;
    uint64_t number;

    if (argc != 3)
    {
        fprintf(stderr, "Usage: %s <string | ip | uint32 | uint16 | uint8 | bool> <data>\n", args[0]);
        return 1;
    }

    if (strcmp(args[1], "string") == 0)
    {
        len = strlen(args[2]) + 1;
        data = malloc(len);
        if (data != NULL)
            memcpy(data, args[2], len);
    }
    else if (strcmp(args[1], "ip") == 0)
    {
        struct in_addr addr;

        if (inet_pton(AF_INET, args[2], &addr) != 1)
        {
            fprintf(stderr, "Invalid IPv4 address `%s`\n", args[2]);
            return 1;
        }
        len = sizeof(addr.s_addr);
        data = malloc(len);
        if (data != NULL)
            memcpy(data, &addr.s_addr, len);
    }
    else if (strcmp(args[1], "uint32") == 0)
    {
        uint32_t value;

        if (!parse_uint(args[2], UINT32_MAX, &number))
        {
            fprintf(stderr, "Invalid uint32 value `%s`\n", args[2]);
            return 1;
        }
        value = htonl((uint32_t)number);
        len = sizeof(value);
        data = malloc(len);
        if (data != NULL)
            memcpy(data, &value, len);
    }
    else if (strcmp(args[1], "uint16") == 0)
    {
        uint16_t value;

        if (!parse_uint(args[2], UINT16_MAX, &number))
        {
            fprintf(stderr, "Invalid uint16 value `%s`\n", args[2]);
            return 1;
        }
        value = htons((uint16_t)number);
        len = sizeof(value);
        data = malloc(len);
        if (data != NULL)
            memcpy(data, &value, len);
    }
    else if (strcmp(args[1], "uint8") == 0)
    {
        uint8_t value;

        if (!parse_uint(args[2], UINT8_MAX, &number))
        {
            fprintf(stderr, "Invalid uint8 value `%s`\n", args[2]);
            return 1;
        }
        value = (uint8_t)number;
        len = sizeof(value);
        data = malloc(len);
        if (data != NULL)
            memcpy(data, &value, len);
    }
    else if (strcmp(args[1], "bool") == 0)
    {
        uint8_t value;

        if (strcmp(args[2], "false") == 0)
            value = 0;
        else if (strcmp(args[2], "true") == 0)
            value = 1;
        else
        {
            fprintf(stderr, "Unknown value `%s` for datatype bool!\n", args[2]);
            return 1;
        }
        len = sizeof(value);
        data = malloc(len);
        if (data != NULL)
            memcpy(data, &value, len);
    }
    else
    {
        fprintf(stderr, "Unknown data type `%s`!\n", args[1]);
        return 1;
    }

    if (data == NULL)
    {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }

    printf("XOR'ing %zu bytes of data...\n", len);
    xor_encode(data, len);
    for (i = 0; i < len; i++)
        printf("\\x%02X", (unsigned int)data[i]);
    printf("\n");

    free(data);
    return 0;
}
