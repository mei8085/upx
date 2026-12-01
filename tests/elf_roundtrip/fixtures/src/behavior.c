/*
 * behavior.c - deterministic observable-behavior fixture for the UPX
 * ELF round-trip integration suite.
 *
 * The same source is compiled into several ELF loading layouts
 * (ET_EXEC/ET_DYN, static/dynamic, custom linker scripts, ...).
 * Every build bakes its layout identity into LAYOUT_TAG so that a
 * round-trip can prove the *same program* ran before and after packing:
 *
 *   baseline (original)  -> capture observable behavior
 *   packed                -> capture observable behavior, must match
 *   unpacked              -> capture observable behavior, must match
 *
 * Observable surface (all deterministic, no locale / time / PID noise):
 *   - stdout lines: TAG, ARGC, ARG[i], ENV, STDIN lines, SUM, SIDECAR
 *   - stderr:       only a fixed diagnostic if the sidecar cannot be written
 *   - exit status:  EXIT:<n> argument selects the process exit code
 *   - file effect:   UPX_RT_OUTFILE names a sidecar file with fixed content
 *
 * The program deliberately uses only libc + raw stdio so it links under
 * both dynamic and static configurations.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef LAYOUT_TAG
#define LAYOUT_TAG "untagged"
#endif

#define RT_STDIN_MAX_LINES 4
#define RT_LINE_MAX 512

static unsigned long long rt_checksum(const char *tag)
{
    /* Fixed mixing function over the tag and a fixed integer sequence. */
    unsigned long long acc = 0x9e3779b97f4a7c15ULL;
    for (const unsigned char *p = (const unsigned char *) tag; *p; ++p) {
        acc ^= (unsigned long long) *p;
        acc *= 0x100000001b3ULL; /* FNV-64 prime */
    }
    for (int i = 1; i <= 128; ++i) {
        acc = acc * 131ULL + (unsigned long long) i * 4099ULL;
        acc ^= (unsigned long long) (i & 0xff) << 24;
    }
    return acc;
}

int main(int argc, char **argv)
{
    int exit_code = 0;

    printf("TAG=%s\n", LAYOUT_TAG);
    printf("ARGC=%d\n", argc);
    for (int i = 0; i < argc; ++i)
        printf("ARG[%d]=%s\n", i, argv[i] ? argv[i] : "<null>");

    const char *env_value = getenv("UPX_RT_ENV");
    printf("ENV_UPX_RT_ENV=%s\n", env_value ? env_value : "<unset>");

    /* Echo up to RT_STDIN_MAX_LINES stdin lines verbatim (newline stripped). */
    char line[RT_LINE_MAX];
    int lines = 0;
    while (lines < RT_STDIN_MAX_LINES && fgets(line, sizeof(line), stdin) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        printf("STDIN[%d]=%s\n", lines, line);
        ++lines;
    }
    if (lines == 0)
        printf("STDIN=<eof>\n");

    unsigned long long sum = rt_checksum(LAYOUT_TAG);
    printf("SUM=%llu\n", sum);

    /* Exit-code selector: an argument exactly "EXIT:<n>". */
    for (int i = 1; i < argc; ++i) {
        if (strncmp(argv[i], "EXIT:", 5) == 0) {
            int code = atoi(argv[i] + 5);
            if (code < 0) code = 0;
            if (code > 255) code = 255;
            exit_code = code;
        }
    }

    /* Optional deterministic file side effect. */
    const char *outfile = getenv("UPX_RT_OUTFILE");
    if (outfile != NULL && outfile[0] != '\0') {
        FILE *f = fopen(outfile, "w");
        if (f == NULL) {
            fprintf(stderr, "RT_ERROR: cannot write sidecar '%s'\n", outfile);
            return 66;
        }
        fprintf(f, "sidecar tag=%s sum=%llu code=%d\n", LAYOUT_TAG, sum, exit_code);
        if (fclose(f) != 0) {
            fprintf(stderr, "RT_ERROR: cannot close sidecar '%s'\n", outfile);
            return 67;
        }
        printf("SIDECAR=written\n");
    }

    /* Flush explicitly so a packed stub cannot lose buffered output. */
    if (fflush(stdout) != 0) {
        fprintf(stderr, "RT_ERROR: stdout flush failed\n");
        return 68;
    }
    return exit_code;
}
