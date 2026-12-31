#define _GNU_SOURCE

#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include <fcntl.h>

#include "includes.h"
#include "rand.h"

static uint32_t x, y, z, w;

static void rand_seed_from_urandom(void)
{
    int fd = open("/dev/urandom", O_RDONLY);
    uint32_t seed[4];

    if (fd != -1)
    {
        ssize_t got = read(fd, seed, sizeof (seed));
        close(fd);
        if (got == (ssize_t)sizeof (seed))
        {
            x = seed[0];
            y = seed[1];
            z = seed[2];
            w = seed[3];
            if ((x | y | z | w) != 0)
                return;
        }
    }

    x = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    y = (uint32_t)getpid() ^ (uint32_t)getppid();
    z = (uint32_t)clock() ^ (uint32_t)(uintptr_t)&x;
    w = z ^ y;
    if ((x | y | z | w) == 0)
        w = 0x9e3779b9u;
}

void rand_init(void)
{
    rand_seed_from_urandom();
}

uint32_t rand_next(void) //period 2^96-1
{
    uint32_t t = x;
    t ^= t << 11;
    t ^= t >> 8;
    x = y; y = z; z = w;
    w ^= w >> 19;
    w ^= t;
    return w;
}

void rand_str(char *str, int len) // Generate random buffer (not alphanumeric!) of length len
{
    while (len > 0)
    {
        uint32_t r = rand_next();

        if (len >= 4)
        {
            memcpy(str, &r, sizeof (r));
            str += sizeof (r);
            len -= (int)sizeof (r);
        }
        else if (len >= 2)
        {
            uint16_t h = (uint16_t)(r & 0xFFFF);
            memcpy(str, &h, sizeof (h));
            str += sizeof (h);
            len -= (int)sizeof (h);
        }
        else
        {
            *str++ = (char)(r & 0xFF);
            len--;
        }
    }
}

void rand_alphastr(uint8_t *str, int len) // Random alphanumeric string, more expensive than rand_str
{
    const char alphaset[] = "abcdefghijklmnopqrstuvw012345678";
    const uint32_t set_len = (uint32_t)(sizeof (alphaset) - 1); /* exclude NUL */

    while (len > 0)
    {
        if (len >= (int)sizeof (uint32_t))
        {
            int i;
            uint32_t entropy = rand_next();

            for (i = 0; i < (int)sizeof (uint32_t); i++)
            {
                uint32_t tmp = entropy & 0xff;

                entropy = entropy >> 8;
                tmp = tmp >> 3; /* 0..31 */
                *str++ = (uint8_t)alphaset[tmp % set_len];
            }
            len -= (int)sizeof (uint32_t);
        }
        else
        {
            *str++ = (uint8_t)alphaset[rand_next() % set_len];
            len--;
        }
    }
}
