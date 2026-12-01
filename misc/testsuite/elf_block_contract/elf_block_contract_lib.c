/*
 * Copyright (C) Markus Franz Xaver Johannes Oberhumer
 *
 * Local shared-library fixture source for the ELF compressed-block
 * contract tests.  Compiled with -shared -fPIC into an ELF ET_DYN shared
 * object and packed by the UPX executable under test.  The de-compressed
 * artifact is exercised through dlopen()/dlsym() by the test driver so
 * that output safety is verified for the shlib code path as well.
 */

int elf_block_contract_add(int a, int b) {
    return a + b;
}
