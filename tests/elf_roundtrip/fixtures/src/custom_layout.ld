/*
 * custom_layout.ld - unusual but valid x86-64 ET_EXEC loading layout.
 *
 * This is a SECTIONS-only linker script (no explicit PHDRS block) so it
 * works with the base binutils in this environment.  The linker still
 * emits the standard PT_LOAD segments, but with deliberately non-default
 * VMAs and permissions:
 *
 *   region 0x400000  R-- : ELF/Phdr headers + read-only dynamic metadata
 *                          (.interp/.dynsym/.dynstr/.hash/.rela ...)
 *   region 0x402000  R-X : .text/.init/.fini/.eh_frame
 *   region 0x410000  R-- : .rodata
 *   region 0x420000  RW- : .dynamic/.got/.data/.init_array/.bss
 *
 * The gaps between regions and the split permissions exercise UPX's
 * segment walking and its first-PT_LOAD / alignment handling.  The first
 * location is advanced by SIZEOF_HEADERS exactly like the built-in
 * linker script so that the first PT_LOAD covers the ELF and program
 * headers at file offset 0 (a hard UPX loading constraint).
 *
 * Build (dynamic ET_EXEC):
 *   gcc -O2 -no-pie -Wl,-T,custom_layout.ld behavior.c -o custom-split
 */
ENTRY(_start)

SECTIONS
{
    . = 0x400000 + SIZEOF_HEADERS;

    .interp            : { *(.interp) }
    .note.gnu.property : { *(.note.gnu.property) }
    .note.ABI-tag      : { *(.note.ABI-tag) }
    .hash              : { *(.hash) }
    .gnu.hash          : { *(.gnu.hash) }
    .dynsym            : { *(.dynsym) }
    .dynstr            : { *(.dynstr) }
    .rela.dyn          : { *(.rela.dyn) }
    .rela.plt          : { *(.rela.plt) }

    . = 0x402000;
    .text : {
        *(.text.startup .text.startup.*)
        *(.text.hot .text.hot.*)
        *(.text.unlikely .text.unlikely.*)
        *(.text .text.*)
        *(.init)
        *(.fini)
        *(.eh_frame_hdr)
        *(.eh_frame)
    }

    . = 0x410000;
    .rodata : {
        *(.rodata .rodata.*)
    }

    . = 0x420000;
    .dynamic : { *(.dynamic) }
    .got : { *(.got) }
    .got.plt : { *(.got.plt) }
    .data : {
        *(.data .data.*)
    }
    .data.rel.ro : {
        *(.data.rel.ro .data.rel.ro.*)
    }
    .init_array : {
        __init_array_start = .;
        *(.init_array .init_array.*)
        __init_array_end = .;
    }
    .fini_array : {
        __fini_array_start = .;
        *(.fini_array .fini_array.*)
        __fini_array_end = .;
    }
    .bss : {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        _end = .;
        PROVIDE(end = .);
    }

    /DISCARD/ : {
        *(.comment)
        *(.note.gnu.build-id)
    }
}

/* vim:set ft=ld ts=4 sw=4 et: */
