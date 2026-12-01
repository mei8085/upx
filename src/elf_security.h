/* elf_security.h -- recognition and honest accounting of GNU security
   attributes (PT_GNU_STACK / PT_GNU_RELRO / PT_GNU_PROPERTY) in ELF files.

   This file is part of the UPX executable compressor.

   Copyright (C) Markus Franz Xaver Johannes Oberhumer
   Copyright (C) Laszlo Molnar
   Copyright (C) John F. Reiser
   All Rights Reserved.

   UPX and the UCL library are free software; you can redistribute them
   and/or modify them under the terms of the GNU General Public License as
   published by the Free Software Foundation; either version 2 of
   the License, or (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; see the file COPYING.
   If not, write to the Free Software Foundation, Inc.,
   59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.

   Markus F.X.J. Oberhumer              Laszlo Molnar
   <markus@oberhumer.com>               <ezerotven+github@gmail.com>
 */

#pragma once

#include "conf.h"

#include <string>

// All parsing in this module is bounds-checked and noexcept: a malformed or
// truncated image yields a partial/empty Profile instead of throwing, so the
// reporting paths can never disturb pack/unpack/list operations.

namespace upx {
namespace elfsec {

// One bit per distinct GNU security commitment.  These bits describe what a
// program DECLARES; they do not by themselves say whether the UPX stub can
// honor the protection (see degradedByStub()).
enum SecBit : unsigned {
    SEC_NONE = 0,
    SEC_STACK_NX = 1u << 0,   // PT_GNU_STACK present without PF_X (non-exec stack)
    SEC_STACK_EXEC = 1u << 1, // PT_GNU_STACK present with PF_X (executable stack)
    SEC_RELRO = 1u << 2,      // PT_GNU_RELRO present
    SEC_BIND_NOW = 1u << 3,   // DF_BIND_NOW / DT_BIND_NOW / DF_1_NOW
    SEC_CET_IBT = 1u << 4,    // GNU_PROPERTY_X86_FEATURE_1_IBT (x86 CET)
    SEC_CET_SHSTK = 1u << 5,  // GNU_PROPERTY_X86_FEATURE_1_SHSTK (x86 CET)
    SEC_ARM_BTI = 1u << 6,    // GNU_PROPERTY_AARCH64_FEATURE_1_BTI
    SEC_ARM_PAC = 1u << 7,    // GNU_PROPERTY_AARCH64_FEATURE_1_PAC
    SEC_OTHER_PROP = 1u << 8  // other/unknown GNU property payload
};

// CPU vulnerability mitigations that the hand-written UPX decompression stub
// does not implement (no CET/BTI/PAC-compatible entry code, and the packed
// outer ELF does not carry the corresponding PT_GNU_PROPERTY declaration).
// Packing an original that declares these therefore degrades the protection
// unless the user explicitly accepts it.
inline constexpr unsigned SEC_CPU_MITIGATIONS =
    SEC_CET_IBT | SEC_CET_SHSTK | SEC_ARM_BTI | SEC_ARM_PAC;

struct Profile {
    bool valid = false;        // ELF magic and a usable header were found
    unsigned char cls = 0;     // EI_CLASS: 1 == ELFCLASS32, 2 == ELFCLASS64
    unsigned char data = 0;    // EI_DATA: 1 == little-endian, 2 == big-endian
    unsigned machine = 0;      // e_machine (EM_*)
    unsigned phnum = 0;        // e_phnum
    unsigned bits = SEC_NONE;  // union of SecBit recognized in this image

    bool has_gnu_stack = false;
    unsigned stack_flags = 0; // raw PT_GNU_STACK p_flags
    bool has_gnu_relro = false;
    bool bind_now = false;     // any of DT_FLAGS/DF_BIND_NOW, DT_BIND_NOW, DT_FLAGS_1/DF_1_NOW

    bool has_gnu_property_phdr = false; // dedicated PT_GNU_PROPERTY segment
    bool has_property_note = false;     // NT_GNU_PROPERTY_TYPE_0 note found anywhere
    bool has_other_prop = false;        // other/unknown GNU property payload seen
    unsigned property_notes = 0;        // number of property descriptors parsed
    unsigned x86_cet = 0;               // raw GNU_PROPERTY_X86_FEATURE_1_AND value
    unsigned arm_feat = 0;             // raw GNU_PROPERTY_AARCH64_FEATURE_1_AND value
};

// Parse a complete ELF file image.  `image` must remain valid for the call.
Profile parse(const byte *image, size_t size) noexcept;

// Merge structural fields from `hdr` (a decompressed Ehdr+Phdrs block) into
// `dst` (typically parsed from the packed file image).  Only fields that hdr
// can authoritatively provide are copied; property note bits stay with dst.
void merge_header_profile(Profile &dst, const Profile &hdr) noexcept;

// Recompute Profile::bits from the raw fields.
unsigned derive_bits(const Profile &p) noexcept;

// Subset of `bits` that packing would degrade because the UPX stub cannot
// provide the corresponding CPU mitigation.
unsigned degraded_by_stub(unsigned bits) noexcept;

// Protection actually declared by a packed UPX outer ELF (PT_GNU_STACK only).
unsigned packed_effective_bits(const Profile &packed_image) noexcept;

// Human-readable stable token for a single SecBit (e.g. "CET-IBT").
const char *bit_token(unsigned bit) noexcept;

// Join the set bits of `bits` with `sep` (tokens sorted in enum order).
std::string format_bits(unsigned bits, const char *sep = ",");

// Short human summary of the ORIGINAL program's declared GNU attributes,
// e.g. "NX stack; RELRO=full; BIND_NOW; CET=IBT+SHSTK".
std::string format_original(const Profile &p);

// Short summary of the protection actually declared by a packed UPX outer
// ELF (PT_GNU_STACK propagated; no PT_GNU_RELRO/PT_GNU_PROPERTY for stub).
std::string format_packed_effective(const Profile &packed_image);

// Compact machine-greppable line for `upx -l`.  `original` is the recovered
// original commitment (packed-image notes + decompressed header), `packed`
// is the profile of the packed outer ELF itself.
std::string format_list_line(const Profile &original, const Profile &packed);

// Detailed multi-line report for `upx --fileinfo` / pack acceptance / unpack.
// `is_packed` selects the wording for the stub-effective view.
std::string format_detailed_report(const Profile &original, const Profile &packed,
                                   bool is_packed, bool accepted_degradation);

// UPX-private security manifest carried as an extra PT_NOTE in packed files so
// that `upx -l` / `--fileinfo` / `-d` can recover the exact original
// commitment without decompressing anything.  The blob is a complete note
// (ElfXX_Nhdr + name + descriptor), serialized little-endian.
std::string build_manifest_note(const Profile &p);
bool parse_manifest_note(const byte *image, size_t size, Profile &out) noexcept;

// Return a copy of a PT_NOTE/PT_GNU_PROPERTY segment body in which the
// processor CPU-feature AND values (x86 CET IBT/SHSTK, AArch64 BTI/PAC) are
// cleared in place.  Layout and size are preserved; anything unrecognized is
// copied unchanged.  Used when packing proceeds after an explicit acceptance
// of the stub's protection degradation, so the packed outer ELF does not keep
// broadcasting CPU mitigations the decompression stub cannot provide.
std::string neutralize_cpu_mitigation_notes(const byte *blob, size_t len, bool big_endian);

} // namespace elfsec
} // namespace upx

/* vim:set ts=4 sw=4 et: */
