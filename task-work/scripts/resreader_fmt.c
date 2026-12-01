/* Locate appended resource via ELF section-header-table end (the original
   locating method), then parse the resource's own length-prefixed format:
   [8-byte magic "RESRES02"][LE32 payload_len][payload...] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

static uint16_t rd16(const unsigned char *p){ return (uint16_t)p[0] | ((uint16_t)p[1]<<8); }
static uint32_t rd32(const unsigned char *p){ return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); }
static uint64_t rd64(const unsigned char *p){ uint64_t v=0; for(int i=7;i>=0;--i) v=(v<<8)|p[i]; return v; }

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/proc/self/exe";
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror("open"); return 2; }
    struct stat st;
    if (fstat(fd, &st)) { perror("fstat"); return 2; }
    size_t fsize = (size_t)st.st_size;
    unsigned char *buf = malloc(fsize ? fsize : 1);
    if (pread(fd, buf, fsize, 0) != (ssize_t)fsize) { perror("pread"); return 2; }
    close(fd);

    static const unsigned char elfmag[4] = {0x7f,'E','L','F'};
    if (fsize < 64 || memcmp(buf, elfmag, 4) != 0) { fprintf(stderr, "not ELF\n"); return 2; }
    int cls = buf[4];
    uint64_t shoff, shentsize, shnum;
    if (cls == 2) { shoff = rd64(buf+0x28); shentsize = rd16(buf+0x3a); shnum = rd16(buf+0x3c); }
    else         { shoff = rd32(buf+0x20); shentsize = rd16(buf+0x2e); shnum = rd16(buf+0x30); }
    uint64_t elf_end = shoff + (uint64_t)shentsize * shnum;
    if (fsize <= elf_end + 12) { printf("NO_RESOURCE\n"); return 0; }
    size_t off = (size_t)elf_end;
    if (memcmp(buf+off, "RESRES02", 8) != 0) {
        printf("BAD_MAGIC@%zu:%02x%02x%02x%02x\n", off, buf[off],buf[off+1],buf[off+2],buf[off+3]);
        return 3;
    }
    uint32_t plen = rd32(buf + off + 8);
    if ((uint64_t)off + 12 + plen > fsize) { printf("BAD_LEN %u\n", plen); return 4; }
    printf("RESOURCE_OK len=%u\n", plen);
    fwrite(buf + off + 12, 1, plen, stdout);
    printf("\n");
    return 0;
}
