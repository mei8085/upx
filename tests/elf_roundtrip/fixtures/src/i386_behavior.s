/*
 * i386_behavior.s - ELF32 (Intel 80386) loading-layout fixture.
 *
 * A minimal, libc-free, statically-linked 32-bit program built with
 *   as --32 i386_behavior.s -o i386_behavior.o
 *   ld -m elf_i386 i386_behavior.o -o i386-asm
 *
 * It uses the Linux i386 int $0x80 ABI directly (write=4, exit=1) so
 * that no 32-bit libc development package is required.  It emits the same
 * deterministic "TAG=.../SUM=..." shape as behavior.c, letting the
 * round-trip harness compare observable stdout across original, packed
 * and unpacked stages for the ELF32 layout class.
 *
 * NOTE on GAS Intel syntax: a bare symbol in `mov reg, sym` is a memory
 * operand; lengths are therefore written as numeric immediates here.
 */

    .intel_syntax noprefix
    .text
    .globl _start


_start:
    /* Deterministic checksum over the 18 tag bytes "i386-asm-roundtrip". */
    lea    esi, [tag_bytes]
    mov    ecx, 18
    xor    eax, eax
.Lchecksum:
    movzx  edx, byte ptr [esi]
    add    eax, edx
    imul   eax, eax, 31
    inc    esi
    dec    ecx
    jnz    .Lchecksum

    /* Convert the 32-bit checksum to decimal.  Buffer layout:
       numbuf[0..18] digits (written backwards), numbuf[19] = newline. */
    lea    edi, [numbuf + 19]
    mov    byte ptr [edi], 10          /* newline at numbuf[19] */
    dec    edi                         /* first digit slot = numbuf[18] */
    mov    ecx, 10
.Lconvert:
    xor    edx, edx
    div    ecx                         /* EDX:EAX / 10 */
    add    dl, 48                     /* '0' + remainder */
    mov    byte ptr [edi], dl
    dec    edi
    test   eax, eax
    jnz    .Lconvert
    inc    edi                         /* edi -> first digit */

    /* write(1, "TAG=i386-asm\n", 13) */
    mov    eax, 4
    mov    ebx, 1
    lea    ecx, [tagline]
    mov    edx, 13
    int    0x80

    /* write(1, "SUM=", 4) */
    mov    eax, 4
    mov    ebx, 1
    lea    ecx, [sum_prefix]
    mov    edx, 4
    int    0x80

    /* write(1, first_digit .. numbuf+20): length = numbuf+20 - edi */
    mov    eax, 4
    mov    ebx, 1
    mov    ecx, edi
    lea    edx, [numbuf + 20]
    sub    edx, edi
    int    0x80

    /* exit(0) */
    mov    eax, 1
    xor    ebx, ebx
    int    0x80

    .section .rodata
tagline:
    .ascii "TAG=i386-asm\n"            /* 13 bytes */
sum_prefix:
    .ascii "SUM="                      /* 4 bytes */
tag_bytes:
    .ascii "i386-asm-roundtrip"        /* 18 bytes */

    .bss
    .align 4
numbuf:
    .skip 20

/* vim:set ft=gas ts=4 sw=4 et: */
