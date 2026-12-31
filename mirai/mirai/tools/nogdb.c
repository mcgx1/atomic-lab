#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>

static int patch_elf32(Elf32_Ehdr *header)
{
    printf("[*] Current header values:\n");
    printf("\te_shoff:%llu\n\te_shnum:%u\n\te_shstrndx:%u\n",
           (unsigned long long)header->e_shoff, (unsigned)header->e_shnum,
           (unsigned)header->e_shstrndx);

    header->e_shoff = 0xffffu;
    header->e_shnum = 0xffffu;
    header->e_shstrndx = 0xffffu;

    printf("[*] Patched header values:\n");
    printf("\te_shoff:%llu\n\te_shnum:%u\n\te_shstrndx:%u\n",
           (unsigned long long)header->e_shoff, (unsigned)header->e_shnum,
           (unsigned)header->e_shstrndx);
    return 0;
}

static int patch_elf64(Elf64_Ehdr *header)
{
    printf("[*] Current header values:\n");
    printf("\te_shoff:%llu\n\te_shnum:%u\n\te_shstrndx:%u\n",
           (unsigned long long)header->e_shoff, (unsigned)header->e_shnum,
           (unsigned)header->e_shstrndx);

    header->e_shoff = 0xffffu;
    header->e_shnum = 0xffffu;
    header->e_shstrndx = 0xffffu;

    printf("[*] Patched header values:\n");
    printf("\te_shoff:%llu\n\te_shnum:%u\n\te_shstrndx:%u\n",
           (unsigned long long)header->e_shoff, (unsigned)header->e_shnum,
           (unsigned)header->e_shstrndx);
    return 0;
}

int main(int argc, char **argv)
{
    int fd;
    struct stat st;
    void *map;
    size_t map_len, header_size;
    unsigned char elf_class;

    if (argc != 2)
    {
        fprintf(stderr, "Usage: %s <32-bit-or-64-bit ELF file>\n", argv[0]);
        return 1;
    }

    fd = open(argv[1], O_RDWR);
    if (fd < 0)
    {
        perror("open");
        return 1;
    }
    if (fstat(fd, &st) != 0)
    {
        perror("fstat");
        close(fd);
        return 1;
    }
    if (st.st_size < (off_t)sizeof(Elf32_Ehdr))
    {
        fprintf(stderr, "%s is too small to be an ELF file\n", argv[1]);
        close(fd);
        return 1;
    }

    map_len = (st.st_size < (off_t)sizeof(Elf64_Ehdr)) ? (size_t)st.st_size : sizeof(Elf64_Ehdr);
    map = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED)
    {
        perror("mmap");
        close(fd);
        return 1;
    }

    if (memcmp(map, ELFMAG, SELFMAG) != 0)
    {
        fprintf(stderr, "%s is not an ELF file\n", argv[1]);
        munmap(map, map_len);
        close(fd);
        return 1;
    }

    printf(".: Elf corrupt :.\n");
    elf_class = ((unsigned char *)map)[EI_CLASS];
    if (elf_class == ELFCLASS32)
    {
        header_size = sizeof(Elf32_Ehdr);
        patch_elf32((Elf32_Ehdr *)map);
    }
    else if (elf_class == ELFCLASS64)
    {
        header_size = sizeof(Elf64_Ehdr);
        if (st.st_size < (off_t)header_size || map_len < header_size)
        {
            fprintf(stderr, "%s is truncated\n", argv[1]);
            munmap(map, map_len);
            close(fd);
            return 1;
        }
        patch_elf64((Elf64_Ehdr *)map);
    }
    else
    {
        fprintf(stderr, "Unsupported ELF class %u\n", (unsigned)elf_class);
        munmap(map, map_len);
        close(fd);
        return 1;
    }

    if (msync(map, header_size, MS_SYNC) != 0)
    {
        perror("msync");
        munmap(map, map_len);
        close(fd);
        return 1;
    }
    if (munmap(map, map_len) != 0)
    {
        perror("munmap");
        close(fd);
        return 1;
    }
    if (close(fd) != 0)
    {
        perror("close");
        return 1;
    }

    printf("You should no longer be able to run \"%s\" inside GDB\n", argv[1]);
    return 0;
}
