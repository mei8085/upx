# ELF compressed-block structure contract tests

These are integration tests for the security decision UPX makes when it
opens an untrusted, already-packed Linux ELF file.  The decision must
depend **only** on whether the on-disk compressed-block structure can be
safely interpreted — never on a command-line choice, on an integrity
report, or on an attempted de-compression.

## The contract under test

A packed Linux ELF carries, near its end, the following nested structure
(see `src/p_unix.h` and `src/p_lx_elf.cpp`):

```
l_info      12 bytes   loader anchor, contains the "UPX!" magic
p_info      12 bytes   original file size, block size, program id
b_info      12 bytes   per compressed block: uncompressed/compressed
                       sizes, method and filter id, followed by payload
... more b_info blocks, loader tables ...
PackHeader  32 bytes   trailing identification header
overlay_offset 4 bytes absolute file offset of l_info+1 (little endian)
```

Two layers guard the file, and the tests assert both:

1. **Shallow layer** — `upx -l` reads only the trailing PackHeader /
   overlay anchor.  A file whose anchor survived still *lists*, but
   listing never deep-trusts the contents.
2. **Deep layer** — `upx -t` and `upx -d` run the real unpack logic and
   validate `l_info`, `p_info`, every `b_info` and each compressed block.

The asserted contract is:

* **A. Rejection is structural and option-independent.** Every variant
  that cannot be safely interpreted is rejected (non-zero exit) by `-t`
  and `-d`, under plain, `-f`, `-ff` and `--force-overwrite` invocations.
  Force flags only change file-system policy; they cannot relax a
  structural check. A failed de-compression leaves **no** reconstructed
  output and **no** `.upx` temporary or backup residue; the input file is
  never modified.
* **B. Legitimate artifacts keep working.** A locally built and packed
  ELF passes `-t`, and `-d` restores an output that is **byte-identical**
  to the pre-pack original, starts with the ELF magic and is a usable
  executable / loadable shared library.

## Files

| File | Role |
|------|------|
| `elf_block_contract_exe.c` | fixture source: ET_EXEC and ET_DYN (PIE) executables |
| `elf_block_contract_lib.c` | fixture source: ET_DYN shared library |
| `elf_block_contract_mutate.py` | derives single-boundary malformed variants from a packed fixture (stdlib only, run with `python3 -I`) |
| `elf_block_contract_generate.sh` | compiles, packs and mutates the local fixtures |
| `elf_block_contract_test.sh` | the test driver (Part A rejection / Part B restore) |

## Malformed variants

Each variant damages exactly one format boundary so a failure points at
the specific check that should fire:

* `linfo_magic_bad` — `l_info.l_magic` overwritten (anchor broken)
* `pinfo_filesize_huge`, `pinfo_blocksize_huge`, `pinfo_blocksize_zero`
  — implausible `p_info` size fields
* `binfo_szcpr_zero`, `binfo_szunc_zero`, `binfo_szcpr_overflow` —
  invalid first `b_info` sizes
* `binfo_method_unknown` — unknown compression method id
* `overlay_offset_beyond_eof` — trailing offset points past EOF
* `packheader_zeroed` — trailing PackHeader destroyed
* `payload_flipped` — structure parses, compressed data itself is bad
* `truncated_tail` — truncated above the 512-byte minimum, anchor lost
* `elf_magic_only`, `random_garbage` — nothing interpret-able at all

Variants whose trailing anchor is destroyed (`overlay_offset_beyond_eof`,
`packheader_zeroed`, `truncated_tail`, `elf_magic_only`, `random_garbage`)
are rejected even by the shallow `-l`; the rest still list but are
rejected by `-t`/`-d`.

## Running

Via CTest (recommended; the driver is registered as
`upx-elf-block-contract` on Linux):

```
ctest -R '^upx-elf-block-contract$' --output-on-failure
```

Standalone:

```
upx_exe=/path/to/upx bash misc/testsuite/elf_block_contract/elf_block_contract_test.sh
```

All fixtures are generated into a private scratch directory and removed
on success. Set `UPX_ELF_BLOCK_TEST_KEEP_WORKDIR=1` to keep them for
inspection. Nothing is downloaded; the only requirements are a working
C compiler, `python3`, and standard POSIX tools.
