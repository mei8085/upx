/* elf_security.cpp -- see elf_security.h */

#include "conf.h"

#include "elf_security.h"

#include <string>

namespace upx {
namespace elfsec {

namespace {

constexpr unsigned PT_LOAD_LOCAL = 1;
constexpr unsigned PT_DYNAMIC_LOCAL = 2;
constexpr unsigned PT_NOTE_LOCAL = 4;
constexpr unsigned PT_GNU_STACK_LOCAL = 0x6474e551u;
constexpr unsigned PT_GNU_RELRO_LOCAL = 0x6474e552u;
constexpr unsigned PT_GNU_PROPERTY_LOCAL = 0x6474e553u;

constexpr unsigned PF_X_LOCAL = 1u;

constexpr unsigned DT_NULL_LOCAL = 0;
constexpr unsigned DT_BIND_NOW_LOCAL = 24;
constexpr unsigned DT_FLAGS_LOCAL = 30;
constexpr unsigned DT_FLAGS_1_LOCAL = 0x6ffffffbu;
constexpr unsigned DF_BIND_NOW_LOCAL = 0x8u;
constexpr unsigned DF_1_NOW_LOCAL = 0x1u;

constexpr unsigned NT_GNU_PROPERTY_TYPE_0_LOCAL = 5;

constexpr unsigned GNU_PROPERTY_AARCH64_FEATURE_1_AND_LOCAL = 0xc0000000u;
constexpr unsigned GNU_PROPERTY_AARCH64_FEATURE_1_BTI_LOCAL = 1u << 0;
constexpr unsigned GNU_PROPERTY_AARCH64_FEATURE_1_PAC_LOCAL = 1u << 1;

constexpr unsigned GNU_PROPERTY_X86_FEATURE_1_AND_LOCAL = 0xc0000002u;
constexpr unsigned GNU_PROPERTY_X86_FEATURE_1_IBT_LOCAL = 1u << 0;
constexpr unsigned GNU_PROPERTY_X86_FEATURE_1_SHSTK_LOCAL = 1u << 1;

constexpr unsigned EI_CLASS_LOCAL = 4;
constexpr unsigned EI_DATA_LOCAL = 5;
constexpr unsigned ELFCLASS32_LOCAL = 1;
constexpr unsigned ELFCLASS64_LOCAL = 2;
constexpr unsigned ELFDATA2LSB_LOCAL = 1;
constexpr unsigned ELFDATA2MSB_LOCAL = 2;

static inline size_t align4(size_t x) noexcept { return (x + 3u) & ~size_t(3); }

static inline unsigned rd16(const byte *p, bool be) noexcept {
    if (be)
        return (unsigned(p[0]) << 8) | unsigned(p[1]);
    return unsigned(p[0]) | (unsigned(p[1]) << 8);
}

static inline unsigned rd32(const byte *p, bool be) noexcept {
    if (be)
        return (unsigned(p[0]) << 24) | (unsigned(p[1]) << 16) | (unsigned(p[2]) << 8) |
               unsigned(p[3]);
    return unsigned(p[0]) | (unsigned(p[1]) << 8) | (unsigned(p[2]) << 16) |
           (unsigned(p[3]) << 24);
}

static inline upx_uint64_t rd64(const byte *p, bool be) noexcept {
    upx_uint64_t hi = rd32(p, be);
    upx_uint64_t lo = rd32(p + 4, be);
    return be ? (hi << 32) | lo : (lo << 32) | hi;
}

// Bounds-checked reader over an image.
struct ImageReader {
    const byte *const base;
    const size_t size;
    const bool be;

    bool ok(size_t off, size_t n) const noexcept { return off <= size && n <= size - off; }

    unsigned u16(size_t off) const noexcept {
        return ok(off, 2) ? rd16(base + off, be) : 0;
    }
    unsigned u32(size_t off) const noexcept {
        return ok(off, 4) ? rd32(base + off, be) : 0;
    }
    upx_uint64_t u64(size_t off) const noexcept {
        return ok(off, 8) ? rd64(base + off, be) : 0;
    }
    const byte *ptr(size_t off, size_t n) const noexcept {
        return ok(off, n) ? base + off : nullptr;
    }
};

void parse_property_descriptor(const byte *desc, size_t len, bool be, Profile &p) noexcept {
    size_t d = 0;
    while (d + 8 <= len) {
        const unsigned pr_type = rd32(desc + d, be);
        const unsigned pr_datasz = rd32(desc + d + 4, be);
        const size_t data_off = d + 8;
        if (pr_datasz > len - data_off)
            break; // truncated descriptor
        const byte *data = desc + data_off;

        if (pr_type == GNU_PROPERTY_X86_FEATURE_1_AND_LOCAL && pr_datasz >= 4) {
            p.x86_cet = rd32(data, be);
            if (p.x86_cet & GNU_PROPERTY_X86_FEATURE_1_IBT_LOCAL)
                p.bits |= SEC_CET_IBT;
            if (p.x86_cet & GNU_PROPERTY_X86_FEATURE_1_SHSTK_LOCAL)
                p.bits |= SEC_CET_SHSTK;
            if (p.x86_cet & ~(GNU_PROPERTY_X86_FEATURE_1_IBT_LOCAL |
                              GNU_PROPERTY_X86_FEATURE_1_SHSTK_LOCAL))
                p.has_other_prop = true;
        } else if (pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND_LOCAL && pr_datasz >= 4) {
            p.arm_feat = rd32(data, be);
            if (p.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI_LOCAL)
                p.bits |= SEC_ARM_BTI;
            if (p.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC_LOCAL)
                p.bits |= SEC_ARM_PAC;
            if (p.arm_feat & ~(GNU_PROPERTY_AARCH64_FEATURE_1_BTI_LOCAL |
                               GNU_PROPERTY_AARCH64_FEATURE_1_PAC_LOCAL))
                p.has_other_prop = true;
        } else if ((pr_type >= 0xc0000000u && pr_type <= 0xdfffffffu) ||
                   (pr_type >= 0xb0000000u && pr_type <= 0xb000ffffu) ||
                   (pr_type >= 0xe0000000u)) {
            // Processor/application/ABI property we do not model further.
            p.has_other_prop = true;
        }

        ++p.property_notes;
        d = data_off + align4(pr_datasz);
    }
}

// Parse one PT_NOTE / PT_GNU_PROPERTY segment body (a sequence of ElfXX_Nhdr).
void parse_note_blob(const byte *blob, size_t len, bool be, Profile &p) noexcept {
    size_t pos = 0;
    while (pos + 12 <= len) {
        const unsigned namesz = rd32(blob + pos, be);
        const unsigned descsz = rd32(blob + pos + 4, be);
        const unsigned type = rd32(blob + pos + 8, be);
        const size_t name_off = pos + 12;
        const size_t desc_off = name_off + align4(namesz);
        if (desc_off > len || descsz > len - desc_off)
            break; // malformed or truncated note

        bool gnu_name = false;
        if (namesz == 4 && name_off + 4 <= len) {
            const byte *nm = blob + name_off;
            gnu_name = (nm[0] == 'G' && nm[1] == 'N' && nm[2] == 'U' && nm[3] == '\0');
        }
        if (type == NT_GNU_PROPERTY_TYPE_0_LOCAL && gnu_name) {
            p.has_property_note = true;
            parse_property_descriptor(blob + desc_off, descsz, be, p);
        }
        pos = desc_off + align4(descsz);
        if (align4(namesz) == 0 && align4(descsz) == 0 && pos <= name_off)
            break; // defensive: no progress
    }
}

void parse_dynamic(const ImageReader &r, size_t ph_off, unsigned cls, Profile &p) noexcept {
    // PT_DYNAMIC phdr fields: p_offset at +0 (32-bit) / +8 (64-bit),
    // p_filesz at +16 (32-bit) / +32 (64-bit).
    const unsigned off_field = (cls == ELFCLASS64_LOCAL) ? 8 : 4;
    const unsigned sz_field = (cls == ELFCLASS64_LOCAL) ? 32 : 16;
    const size_t dyn_off = (size_t)((cls == ELFCLASS64_LOCAL) ? r.u64(ph_off + off_field)
                                                               : r.u32(ph_off + off_field));
    const size_t dyn_sz = (size_t)((cls == ELFCLASS64_LOCAL) ? r.u64(ph_off + sz_field)
                                                               : r.u32(ph_off + sz_field));
    const unsigned ent = (cls == ELFCLASS64_LOCAL) ? 16 : 8;
    const byte *dyn = r.ptr(dyn_off, dyn_sz);
    if (dyn == nullptr)
        return;
    const bool be = r.be;
    size_t n = dyn_sz / ent;
    for (size_t i = 0; i < n; ++i) {
        const byte *e = dyn + i * ent;
        const upx_int64_t tag =
            (cls == ELFCLASS64_LOCAL) ? (upx_int64_t) rd64(e, be) : (upx_int32_t) rd32(e, be);
        if (tag == DT_NULL_LOCAL)
            break;
        const unsigned val =
            (cls == ELFCLASS64_LOCAL) ? (unsigned) rd64(e + 8, be) : rd32(e + 4, be);
        if (tag == DT_BIND_NOW_LOCAL)
            p.bind_now = true;
        else if (tag == DT_FLAGS_LOCAL && (val & DF_BIND_NOW_LOCAL))
            p.bind_now = true;
        else if (tag == (upx_int64_t) DT_FLAGS_1_LOCAL && (val & DF_1_NOW_LOCAL))
            p.bind_now = true;
    }
}

} // anonymous namespace

Profile parse(const byte *image, size_t size) noexcept {
    Profile p;
    if (image == nullptr || size < 64)
        return p;
    if (image[0] != 0x7f || image[1] != 'E' || image[2] != 'L' || image[3] != 'F')
        return p;

    p.cls = image[EI_CLASS_LOCAL];
    p.data = image[EI_DATA_LOCAL];
    if (p.cls != ELFCLASS32_LOCAL && p.cls != ELFCLASS64_LOCAL)
        return p;
    if (p.data != ELFDATA2LSB_LOCAL && p.data != ELFDATA2MSB_LOCAL)
        return p;
    const bool be = (p.data == ELFDATA2MSB_LOCAL);
    const ImageReader r{image, size, be};

    p.machine = r.u16(18); // e_machine is at the same offset in both classes

    const bool is64 = (p.cls == ELFCLASS64_LOCAL);
    const size_t e_phoff = (size_t)(is64 ? r.u64(32) : r.u32(28));
    const unsigned phentsize = r.u16(is64 ? 54 : 42);
    p.phnum = r.u16(is64 ? 56 : 44);
    const unsigned expected_ent = is64 ? 56u : 32u;
    const unsigned ent = (phentsize >= expected_ent && phentsize <= 256) ? phentsize
                                                                         : expected_ent;
    if (p.phnum == 0 || p.phnum > 4096 || !r.ok(e_phoff, (size_t) p.phnum * ent))
        return p;

    p.valid = true;

    for (unsigned j = 0; j < p.phnum; ++j) {
        const size_t ph = e_phoff + (size_t) j * ent;
        const unsigned type = r.u32(ph + 0);
        // p_offset / p_filesz locations differ between Elf32_Phdr and Elf64_Phdr.
        const size_t off_off = is64 ? 8 : 4;
        const size_t filesz_off = is64 ? 32 : 16;
        const size_t flags_off = is64 ? 4 : 24;
        const size_t off = (size_t)(is64 ? r.u64(ph + off_off) : r.u32(ph + off_off));
        const size_t filesz = (size_t)(is64 ? r.u64(ph + filesz_off) : r.u32(ph + filesz_off));
        const unsigned flags = r.u32(ph + flags_off);

        if (type == PT_GNU_STACK_LOCAL) {
            p.has_gnu_stack = true;
            p.stack_flags = flags;
        } else if (type == PT_GNU_RELRO_LOCAL) {
            p.has_gnu_relro = true;
        } else if (type == PT_DYNAMIC_LOCAL) {
            parse_dynamic(r, ph, p.cls, p);
        } else if (type == PT_NOTE_LOCAL || type == PT_GNU_PROPERTY_LOCAL) {
            if (type == PT_GNU_PROPERTY_LOCAL)
                p.has_gnu_property_phdr = true;
            const byte *blob = r.ptr(off, filesz);
            if (blob != nullptr && filesz > 0)
                parse_note_blob(blob, filesz, be, p);
        }
        (void) PT_LOAD_LOCAL;
    }

    p.bits = derive_bits(p);
    return p;
}

void merge_header_profile(Profile &dst, const Profile &hdr) noexcept {
    if (!hdr.valid)
        return;
    // The decompressed Ehdr+Phdrs block authoritatively carries the phdr-level
    // declarations and the dynamic section; the property *payload bits* come
    // from the packed image's copied notes and remain in dst.
    if (hdr.has_gnu_stack) {
        dst.has_gnu_stack = true;
        dst.stack_flags = hdr.stack_flags;
    }
    if (hdr.has_gnu_relro)
        dst.has_gnu_relro = true;
    if (hdr.bind_now)
        dst.bind_now = true;
    if (hdr.has_gnu_property_phdr)
        dst.has_gnu_property_phdr = true;
    if (dst.machine == 0)
        dst.machine = hdr.machine;
    dst.bits = derive_bits(dst);
}

unsigned derive_bits(const Profile &p) noexcept {
    unsigned bits = SEC_NONE;
    if (p.has_gnu_stack)
        bits |= (p.stack_flags & PF_X_LOCAL) ? SEC_STACK_EXEC : SEC_STACK_NX;
    if (p.has_gnu_relro)
        bits |= SEC_RELRO;
    if (p.bind_now)
        bits |= SEC_BIND_NOW;
    if (p.x86_cet & GNU_PROPERTY_X86_FEATURE_1_IBT_LOCAL)
        bits |= SEC_CET_IBT;
    if (p.x86_cet & GNU_PROPERTY_X86_FEATURE_1_SHSTK_LOCAL)
        bits |= SEC_CET_SHSTK;
    if (p.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI_LOCAL)
        bits |= SEC_ARM_BTI;
    if (p.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC_LOCAL)
        bits |= SEC_ARM_PAC;
    if (p.has_other_prop)
        bits |= SEC_OTHER_PROP;
    return bits;
}

unsigned degraded_by_stub(unsigned bits) noexcept { return bits & SEC_CPU_MITIGATIONS; }

unsigned packed_effective_bits(const Profile &packed_image) noexcept {
    // The UPX output keeps the input PT_GNU_STACK phdr verbatim (so the kernel
    // applies the same stack-executability commitment to the stub process).
    // It never emits PT_GNU_RELRO for the stub and never emits
    // PT_GNU_PROPERTY; note payloads copied inside a plain PT_NOTE are not a
    // kernel-recognized CET/BTI declaration and the stub lacks the corresponding
    // entry-code support anyway.
    unsigned eff = SEC_NONE;
    if (packed_image.has_gnu_stack)
        eff |= (packed_image.stack_flags & PF_X_LOCAL) ? SEC_STACK_EXEC : SEC_STACK_NX;
    if (packed_image.has_gnu_relro)
        eff |= SEC_RELRO; // currently never set for a UPX outer ELF
    if (packed_image.has_gnu_property_phdr) {
        if (packed_image.x86_cet & GNU_PROPERTY_X86_FEATURE_1_IBT_LOCAL)
            eff |= SEC_CET_IBT;
        if (packed_image.x86_cet & GNU_PROPERTY_X86_FEATURE_1_SHSTK_LOCAL)
            eff |= SEC_CET_SHSTK;
        if (packed_image.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI_LOCAL)
            eff |= SEC_ARM_BTI;
        if (packed_image.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC_LOCAL)
            eff |= SEC_ARM_PAC;
    }
    return eff;
}

const char *bit_token(unsigned bit) noexcept {
    switch (bit) {
    case SEC_STACK_NX:
        return "NX";
    case SEC_STACK_EXEC:
        return "EXECSTACK";
    case SEC_RELRO:
        return "RELRO";
    case SEC_BIND_NOW:
        return "BIND_NOW";
    case SEC_CET_IBT:
        return "CET-IBT";
    case SEC_CET_SHSTK:
        return "CET-SHSTK";
    case SEC_ARM_BTI:
        return "ARM64-BTI";
    case SEC_ARM_PAC:
        return "ARM64-PAC";
    case SEC_OTHER_PROP:
        return "GNU-PROP";
    default:
        return "UNKNOWN";
    }
}

std::string format_bits(unsigned bits, const char *sep) {
    std::string out;
    static const unsigned order[] = {SEC_STACK_NX,  SEC_STACK_EXEC, SEC_RELRO,
                                     SEC_BIND_NOW,  SEC_CET_IBT,    SEC_CET_SHSTK,
                                     SEC_ARM_BTI,   SEC_ARM_PAC,    SEC_OTHER_PROP};
    for (unsigned b : order) {
        if (bits & b) {
            if (!out.empty())
                out += sep;
            out += bit_token(b);
        }
    }
    if (out.empty())
        out = "none";
    return out;
}

std::string format_original(const Profile &p) {
    std::string s;
    if (p.has_gnu_stack) {
        s += (p.stack_flags & PF_X_LOCAL) ? "executable stack (PT_GNU_STACK=RWE)"
                                         : "non-executable stack NX (PT_GNU_STACK=RW)";
    } else {
        s += "stack executability not declared (no PT_GNU_STACK)";
    }
    if (p.has_gnu_relro)
        s += p.bind_now ? "; RELRO=full (PT_GNU_RELRO + BIND_NOW)"
                        : "; RELRO=partial (PT_GNU_RELRO, lazy binding)";
    else
        s += "; RELRO=none (no PT_GNU_RELRO)";
    if (p.bind_now && !(p.has_gnu_relro))
        s += "; BIND_NOW";

    std::string cpu;
    if (p.x86_cet) {
        if (p.x86_cet & GNU_PROPERTY_X86_FEATURE_1_IBT_LOCAL)
            cpu += "IBT+";
        if (p.x86_cet & GNU_PROPERTY_X86_FEATURE_1_SHSTK_LOCAL)
            cpu += "SHSTK+";
        if (!cpu.empty()) {
            cpu.pop_back(); // trailing '+'
            s += "; x86 CET=" + cpu + " (PT_GNU_PROPERTY)";
        }
    }
    if (p.arm_feat) {
        std::string a;
        if (p.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_BTI_LOCAL)
            a += "BTI+";
        if (p.arm_feat & GNU_PROPERTY_AARCH64_FEATURE_1_PAC_LOCAL)
            a += "PAC+";
        if (!a.empty()) {
            a.pop_back();
            s += "; AArch64 " + a + " (PT_GNU_PROPERTY)";
        }
    }
    if (p.has_other_prop)
        s += "; other GNU property notes";
    return s;
}

std::string format_packed_effective(const Profile &packed_image) {
    const unsigned eff = packed_effective_bits(packed_image);
    std::string s;
    if (eff & SEC_STACK_NX)
        s += "NX stack retained (PT_GNU_STACK propagated)";
    else if (eff & SEC_STACK_EXEC)
        s += "executable stack retained (PT_GNU_STACK propagated)";
    else
        s += "no PT_GNU_STACK in packed ELF";
    if (eff & SEC_RELRO)
        s += "; RELRO declared by stub ELF";
    else
        s += "; no PT_GNU_RELRO on the UPX stub ELF";
    if (eff & SEC_CPU_MITIGATIONS)
        s += "; CPU mitigations declared by packed ELF: " +
             format_bits(eff & SEC_CPU_MITIGATIONS, "+");
    else
        s += "; CPU mitigation (CET/BTI/PAC) NOT provided by the decompression stub";
    return s;
}

std::string format_list_line(const Profile &original, const Profile &packed) {
    std::string s = "  GNU-security original: ";
    s += format_original(original);
    s += "\n  GNU-security stub: ";
    s += format_packed_effective(packed);
    const unsigned degraded = degraded_by_stub(original.bits);
    s += "\n  GNU-security degraded in packed file: " + format_bits(degraded, ",");
    s += " | explicit opt-in: --allow-security-degradation";
    s += " | 'upx -d' restores the original attributes";
    return s;
}

std::string format_detailed_report(const Profile &original, const Profile &packed,
                                   bool is_packed, bool accepted_degradation) {
    std::string s;
    s += "  GNU security attributes (ELF):\n";
    s += "    original program : " + format_original(original) + "\n";
    s += "    packed/stub view : " + format_packed_effective(packed) + "\n";
    const unsigned degraded = degraded_by_stub(original.bits);
    if (degraded) {
        s += "    protection gap   : CPU mitigation(s) " + format_bits(degraded, ",") +
             " are declared by the original but the UPX decompression stub does not "
             "implement them;\n";
        s += "                      copying the PT_NOTE/property bytes must not be read as "
             "proof that the protection is active.\n";
        if (is_packed) {
            s += "                      The packed file therefore runs without these mitigations; "
                 "'upx -d' restores the protected original.\n";
        }
        if (accepted_degradation) {
            if (is_packed) {
                s += "    decision         : this packed file records the degradation; it was "
                     "created with explicit acceptance (--allow-security-degradation).\n";
            } else {
                s += "    decision         : degradation explicitly accepted via "
                     "--allow-security-degradation; packing continues.\n";
            }
        } else {
            s += "    decision         : packing refused; re-run with "
                 "--allow-security-degradation (or -f) to explicitly accept the "
                 "degradation.\n";
        }
    } else {
        s += "    protection gap   : none among the CPU mitigation attributes handled here; "
             "the stack commitment is carried by the propagated PT_GNU_STACK.\n";
        s += "    unpack restore   : 'upx -d' reconstructs the original ELF "
             "(checksum-verified), so all original GNU attributes return.\n";
    }
    return s;
}

/*************************************************************************
// UPX-private security manifest note
//
// Note layout (all multi-byte fields little-endian; the note body is an
// opaque blob copied verbatim by the ELF header writer even on BE targets):
//   Nhdr: namesz=8, descsz=32, type=NT_UPX_SECURITY (0x55505801)
//   name: "UPXSEC\0\0" (8 bytes)
//   desc: 32-byte ManifestDesc
**************************************************************************/

namespace {

constexpr unsigned NT_UPX_SECURITY_LOCAL = 0x55505801u; // 'U','P','X',1
constexpr size_t MANIFEST_DESC_SIZE = 32;
constexpr size_t MANIFEST_NOTE_SIZE = 12 + 8 + MANIFEST_DESC_SIZE; // 52

static inline void put_le16(std::string &s, size_t off, unsigned v) {
    s[off + 0] = char(v & 0xff);
    s[off + 1] = char((v >> 8) & 0xff);
}
static inline void put_le32(std::string &s, size_t off, unsigned v) {
    s[off + 0] = char(v & 0xff);
    s[off + 1] = char((v >> 8) & 0xff);
    s[off + 2] = char((v >> 16) & 0xff);
    s[off + 3] = char((v >> 24) & 0xff);
}

} // anonymous namespace

std::string build_manifest_note(const Profile &p) {
    std::string note(MANIFEST_NOTE_SIZE, '\0');
    // Nhdr
    put_le32(note, 0, 8);                            // namesz
    put_le32(note, 4, (unsigned) MANIFEST_DESC_SIZE); // descsz
    put_le32(note, 8, NT_UPX_SECURITY_LOCAL);        // type
    // name at offset 12: "UPXSEC\0\0"
    note[12] = 'U';
    note[13] = 'P';
    note[14] = 'X';
    note[15] = 'S';
    note[16] = 'E';
    note[17] = 'C';
    note[18] = '\0';
    note[19] = '\0';
    // descriptor at offset 20
    const size_t d = 20;
    note[d + 0] = 'U';
    note[d + 1] = 'P';
    note[d + 2] = 'X';
    note[d + 3] = 'S';
    put_le16(note, d + 4, 1); // version
    put_le16(note, d + 6, p.cls);
    put_le32(note, d + 8, p.machine);
    put_le32(note, d + 12, derive_bits(p));
    put_le32(note, d + 16, p.x86_cet);
    put_le32(note, d + 20, p.arm_feat);
    note[d + 24] = p.has_gnu_stack ? 1 : 0;
    note[d + 25] = (unsigned char) (p.stack_flags & 0xff);
    note[d + 26] = p.has_gnu_relro ? 1 : 0;
    note[d + 27] = p.bind_now ? 1 : 0;
    note[d + 28] = p.has_gnu_property_phdr ? 1 : 0;
    // d+29..d+31 reserved zero
    return note;
}

bool parse_manifest_note(const byte *image, size_t size, Profile &out) noexcept {
    if (image == nullptr || size < MANIFEST_NOTE_SIZE)
        return false;
    // Search for the unique little-endian note header signature.
    const byte sig[12] = {
        0x08, 0x00, 0x00, 0x00, // namesz = 8
        0x20, 0x00, 0x00, 0x00, // descsz = 32
        0x01, 0x58, 0x50, 0x55  // type = 0x55505801 (LE)
    };
    for (size_t i = 0; i + MANIFEST_NOTE_SIZE <= size; ++i) {
        if (memcmp(image + i, sig, sizeof(sig)) != 0)
            continue;
        const byte *name = image + i + 12;
        if (name[0] != 'U' || name[1] != 'P' || name[2] != 'X' || name[3] != 'S' ||
            name[4] != 'E' || name[5] != 'C')
            continue;
        const byte *d = image + i + 20;
        if (d[0] != 'U' || d[1] != 'P' || d[2] != 'X' || d[3] != 'S')
            continue;
        Profile p;
        p.valid = true;
        p.data = ELFDATA2LSB_LOCAL; // manifest descriptor is always LE
        p.cls = d[6] | (d[7] << 8);
        if (p.cls != ELFCLASS32_LOCAL && p.cls != ELFCLASS64_LOCAL)
            p.cls = 0;
        p.machine = rd32(d + 8, false);
        const unsigned bits = rd32(d + 12, false);
        p.x86_cet = rd32(d + 16, false);
        p.arm_feat = rd32(d + 20, false);
        p.has_gnu_stack = (d[24] != 0);
        p.stack_flags = d[25];
        p.has_gnu_relro = (d[26] != 0);
        p.bind_now = (d[27] != 0);
        p.has_gnu_property_phdr = (d[28] != 0);
        p.bits = derive_bits(p);
        // Trust the recorded bits for tokens we do not reconstruct from raw
        // values (e.g. SEC_OTHER_PROP).
        p.bits |= (bits & SEC_OTHER_PROP);
        out = p;
        return true;
    }
    return false;
}

std::string neutralize_cpu_mitigation_notes(const byte *blob, size_t len, bool big_endian) {
    std::string out(reinterpret_cast<const char *>(blob), len);
    if (blob == nullptr || len < 12)
        return out;
    byte *mut = reinterpret_cast<byte *>(&out[0]);

    // Walk the note sequence exactly like parse_note_blob(), but clear the
    // processor CPU-feature AND values in place.  Sizes/offsets are unchanged.
    size_t pos = 0;
    while (pos + 12 <= len) {
        const unsigned namesz = rd32(blob + pos, big_endian);
        const unsigned descsz = rd32(blob + pos + 4, big_endian);
        const unsigned type = rd32(blob + pos + 8, big_endian);
        const size_t name_off = pos + 12;
        const size_t desc_off = name_off + align4(namesz);
        if (desc_off > len || descsz > len - desc_off)
            break;

        bool gnu_name = false;
        if (namesz == 4 && name_off + 4 <= len) {
            const byte *nm = blob + name_off;
            gnu_name = (nm[0] == 'G' && nm[1] == 'N' && nm[2] == 'U' && nm[3] == '\0');
        }
        if (type == NT_GNU_PROPERTY_TYPE_0_LOCAL && gnu_name) {
            size_t d = 0;
            while (d + 8 <= descsz) {
                const unsigned pr_type = rd32(blob + desc_off + d, big_endian);
                const unsigned pr_datasz = rd32(blob + desc_off + d + 4, big_endian);
                const size_t data_off = d + 8;
                if (pr_datasz > descsz - data_off)
                    break;
                if ((pr_type == GNU_PROPERTY_X86_FEATURE_1_AND_LOCAL ||
                     pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND_LOCAL) &&
                    pr_datasz >= 4) {
                    // Zero the feature word (all-zero bits == no mitigations).
                    for (unsigned k = 0; k < 4; ++k)
                        mut[desc_off + data_off + k] = 0;
                }
                d = data_off + align4(pr_datasz);
            }
        }
        pos = desc_off + align4(descsz);
        if (align4(namesz) == 0 && align4(descsz) == 0 && pos <= name_off)
            break;
    }
    return out;
}

} // namespace elfsec
} // namespace upx

/* vim:set ts=4 sw=4 et: */
