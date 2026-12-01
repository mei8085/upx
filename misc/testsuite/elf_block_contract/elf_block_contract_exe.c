/*
 * Copyright (C) Markus Franz Xaver Johannes Oberhumer
 *
 * Local fixture source for the ELF compressed-block contract tests.
 *
 * This file is compiled into two tiny Linux/amd64 ELF executables by
 * elf_block_contract_generate.sh:
 *   - a position-dependent executable (gcc -no-pie, ET_EXEC)
 *   - a position-independent executable (gcc -pie -fPIE, ET_DYN)
 *
 * The resulting binaries are packed by the UPX executable under test to
 * produce the legitimate packed fixtures.  Nothing in this directory is
 * downloaded or fetched at test time.
 */

#include <stdio.h>

int main(int argc, char **argv) {
    (void)argv;
    /* Deterministic, observable output so the de-compressed artifact can
     * be executed as an additional output-safety check. */
    printf("elf-block-contract: argc=%d\n", argc);
    return 0;
}
