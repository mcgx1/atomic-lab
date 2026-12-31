/*
 * Host-runnable unit test for the scanner CIDR allowlist in
 * ../scan_allowlist.h (the same code scanner.c compiles).
 *
 * Build (native):
 *   zig cc -std=c99 -O2 -Wall -Wextra tests/scan_allowlist_test.c -o scan_allowlist_test.exe
 * Build (Linux, compile check only on Windows):
 *   zig cc -target x86_64-linux-musl -std=c99 -O2 -Wall -Wextra tests/scan_allowlist_test.c -o scan_allowlist_test
 */
#include <stdio.h>
#include <stdint.h>

#include "../scan_allowlist.h"

static int failures = 0;
static int checks = 0;

#define CHECK(cond, msg) do { \
    checks++; \
    if (!(cond)) { \
        printf("FAIL (line %d): %s\n", __LINE__, msg); \
        failures++; \
    } \
} while (0)

static uint32_t ip4(uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
    return (a << 24) | (b << 16) | (c << 8) | d;
}

static int net_contains(uint32_t host)
{
    return scan_allow_contains(scan_allow_htonl(host));
}

int main(void)
{
    uint32_t r, addr;
    int i;

    /* Unset env -> default loopback only. */
    scan_allow_reset();
    CHECK(scan_allow_load(NULL) == 1, "NULL env loads default loopback");
    CHECK(scan_allow_len == 1, "default allowlist has one range");
    CHECK(scan_allow[0].network == ip4(127, 0, 0, 0), "default network is 127.0.0.0");
    CHECK(scan_allow[0].mask == 0xff000000u, "default mask is /8");
    CHECK(net_contains(ip4(127, 0, 0, 1)), "127.0.0.1 allowed by default");
    CHECK(net_contains(ip4(127, 255, 255, 254)), "127.255.255.254 allowed by default");
    CHECK(!net_contains(ip4(128, 0, 0, 1)), "128.0.0.1 not allowed by default");
    CHECK(!net_contains(ip4(8, 8, 8, 8)), "8.8.8.8 not allowed by default");
    CHECK(!net_contains(0), "0.0.0.0 not allowed");

    /* Random generation stays inside the range and never returns 0. */
    for (r = 0; r < 2000; r++)
    {
        addr = scan_allow_random(r, r * 2654435761u);
        CHECK(addr != 0, "random address is never 0");
        CHECK(scan_allow_contains(addr), "random address is inside the allowlist");
        CHECK((scan_allow_ntohl(addr) & 0xff000000u) == ip4(127, 0, 0, 0), "random address is in 127/8");
    }

    /* /32 single host: host bits are all masked off. */
    CHECK(scan_allow_load("10.1.2.3/32") == 1, "valid /32 accepted");
    CHECK(scan_allow[0].network == ip4(10, 1, 2, 3), "/32 network is the host");
    CHECK(scan_allow[0].mask == 0xffffffffu, "/32 mask");
    CHECK(net_contains(ip4(10, 1, 2, 3)), "/32 host allowed");
    CHECK(!net_contains(ip4(10, 1, 2, 4)), "/32 neighbor rejected");
    for (r = 0; r < 100; r++)
        CHECK(scan_allow_random(r, 0xffffffffu) == scan_allow_htonl(ip4(10, 1, 2, 3)), "/32 random has no host bits");

    /* Host bits supplied in the CIDR must be masked off at parse time. */
    CHECK(scan_allow_load("192.168.1.77/24") == 1, "valid /24 with host bits accepted");
    CHECK(scan_allow[0].network == ip4(192, 168, 1, 0), "host bits masked from network");
    CHECK(scan_allow[0].mask == 0xffffff00u, "/24 mask");
    for (r = 0; r < 2000; r++)
    {
        addr = scan_allow_random(r, 0xAABBCCDDu);
        CHECK((scan_allow_ntohl(addr) & 0xffffff00u) == ip4(192, 168, 1, 0), "generated address inside 192.168.1/24");
        CHECK(addr != 0, "generated address nonzero");
    }

    /* Multiple ranges, surrounding whitespace and tabs. */
    CHECK(scan_allow_load(" 10.0.0.0/8 ,\t172.16.0.0/12\t, 192.168.0.0/16 ") == 1,
          "three ranges with whitespace accepted");
    CHECK(scan_allow_len == 3, "three ranges loaded");
    CHECK(net_contains(ip4(10, 255, 0, 1)), "10/8 matched");
    CHECK(net_contains(ip4(172, 31, 255, 255)), "172.16/12 matched");
    CHECK(net_contains(ip4(192, 168, 5, 5)), "192.168/16 matched");
    CHECK(!net_contains(ip4(172, 32, 0, 1)), "172.32.0.1 rejected");
    CHECK(!net_contains(ip4(11, 0, 0, 1)), "11.0.0.1 rejected");
    for (r = 0; r < 3000; r++)
        CHECK(scan_allow_contains(scan_allow_random(r, r * 40503u)), "random stays in union of ranges");

    /* Maximum of 8 ranges is accepted; 9 is rejected. */
    CHECK(scan_allow_load("1.0.0.0/8,2.0.0.0/8,3.0.0.0/8,4.0.0.0/8,5.0.0.0/8,6.0.0.0/8,7.0.0.0/8,8.0.0.0/8") == 1,
          "8 ranges accepted");
    CHECK(scan_allow_len == 8, "8 ranges loaded");
    CHECK(scan_allow_load("1.0.0.0/8,2.0.0.0/8,3.0.0.0/8,4.0.0.0/8,5.0.0.0/8,6.0.0.0/8,7.0.0.0/8,8.0.0.0/8,9.0.0.0/8") == 0,
          "9 ranges rejected");
    CHECK(scan_allow_len == 0, "failed load leaves allowlist empty");

    /* Leading zeros in the prefix are tolerated (value is what matters). */
    CHECK(scan_allow_load("10.0.0.0/08") == 1, "prefix /08 accepted as /8");
    CHECK(scan_allow[0].mask == 0xff000000u, "/08 mask is /8");

    /* Malformed inputs: every one must fail closed. */
    {
        static const char *bad[] = {
            "",
            " ",
            "\t",
            ",",
            "10.0.0.0/8,",
            ",10.0.0.0/8",
            "10.0.0.0/8,,172.16.0.0/12",
            "10.0.0.0/0",
            "0.0.0.0/0",
            "0.0.0.0/1",
            "0.0.0.0/8",
            "0.0.0.0/32",
            "10.0.0.0",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/99",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/8x",
            "10.0.0.0/8/9",
            "10.0.0.0/ 8",
            "10.0.0.0 /8",
            "10.0 .0.0/8",
            "10.0.0.0/0008",
            "10.0.0.0.0/8",
            "10.0.0/8",
            "10.0.0.256/8",
            "10.0.0.-1/8",
            "localhost/8",
            "10.0.0.0/8,not-a-cidr",
            "10.0.0.0/8;172.16.0.0/12",
            "10.0.0.0/8\n",
            " 10.0.0.0 / 8 ",
        };

        for (i = 0; i < (int)(sizeof (bad) / sizeof (bad[0])); i++)
        {
            int ok = scan_allow_load(bad[i]);
            checks++;
            if (ok != 0 || scan_allow_len != 0)
            {
                printf("FAIL: malformed input accepted: \"%s\"\n", bad[i]);
                failures++;
            }
            else
            {
                checks++;
                if (scan_allow_contains(scan_allow_htonl(ip4(127, 0, 0, 1))) ||
                    scan_allow_contains(scan_allow_htonl(ip4(10, 0, 0, 1))) ||
                    scan_allow_random(0, 0) != 0)
                {
                    printf("FAIL: failed load did not leave allowlist empty (\"%s\")\n", bad[i]);
                    failures++;
                }
            }
        }
    }

    /* After a failure, a later valid load must recover. */
    CHECK(scan_allow_load("10.0.0.0/8,") == 0, "trailing comma rejected");
    CHECK(scan_allow_load("10.0.0.0/8") == 1, "valid load after failure");
    CHECK(scan_allow_len == 1, "allowlist recovers");
    CHECK(net_contains(ip4(10, 1, 2, 3)), "recovered range matches");

    /* Exhaustive boundary checks for a /31. */
    CHECK(scan_allow_load("192.0.2.0/31") == 1, "/31 accepted");
    CHECK(net_contains(ip4(192, 0, 2, 0)) && net_contains(ip4(192, 0, 2, 1)), "/31 both hosts");
    CHECK(!net_contains(ip4(192, 0, 2, 2)), "/31 excludes neighbor");

    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
