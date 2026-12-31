#include <stdio.h>
#include <unistd.h>

int main(int argc, char **args)
{
    (void)argc;
    (void)args;
    printf("REPORT %s:%s\n", "127.0.0.1", "80");
    fflush(stdout);

    for (;;)
        sleep(1);
}
