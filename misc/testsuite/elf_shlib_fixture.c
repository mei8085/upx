/*
 * ELF shared-library fixture for the UPX integration tests.
 *
 * The test builds several variants of this source file:
 *
 *   (default)                         - real-world library: DT_INIT as
 *                                       provided by crt, plus a constructor
 *                                       in DT_INIT_ARRAY.
 *   UPX_TEST_ELF_SHLIB_LEGACY_INIT    - DT_INIT only.  Must be linked with
 *                                       -nostartfiles and with
 *                                       -Wl,-init,upx_test_elf_shlib_legacy_init
 *                                       so that no DT_INIT_ARRAY exists.
 *   UPX_TEST_ELF_SHLIB_NO_INIT        - neither DT_INIT nor a constructor.
 *                                       Linking this library must succeed, but
 *                                       UPX must refuse to pack it because the
 *                                       initialization contract cannot be met.
 *
 * The exported functions report how often each initialization entry point ran.
 * A correctly packed and dynamically loaded library must run each entry point
 * exactly once, and must not run it again on a second dlopen().
 *
 * The file must stay warning-clean with the project's strict warning flags.
 */

#if defined(__GNUC__) || defined(__clang__)
#define UPX_TEST_EXPORT __attribute__((visibility("default")))
#define UPX_TEST_CONSTRUCTOR __attribute__((constructor))
#else
#define UPX_TEST_EXPORT
#define UPX_TEST_CONSTRUCTOR
#endif

static int upx_test_elf_shlib_legacy_calls;
static int upx_test_elf_shlib_ctor_calls;

UPX_TEST_EXPORT int upx_test_elf_shlib_legacy_count(void);
UPX_TEST_EXPORT int upx_test_elf_shlib_ctor_count(void);
UPX_TEST_EXPORT int upx_test_elf_shlib_init_total(void);
UPX_TEST_EXPORT int upx_test_elf_shlib_ready(void);
UPX_TEST_EXPORT int upx_test_elf_shlib_add(int a, int b);
UPX_TEST_EXPORT int upx_test_elf_shlib_mul(int a, int b);
UPX_TEST_EXPORT const char *upx_test_elf_shlib_tag(void);
UPX_TEST_EXPORT const int upx_test_elf_shlib_exported_value;

#if defined(UPX_TEST_ELF_SHLIB_LEGACY_INIT)
UPX_TEST_EXPORT void upx_test_elf_shlib_legacy_init(void);
UPX_TEST_EXPORT void upx_test_elf_shlib_legacy_init(void) {
    ++upx_test_elf_shlib_legacy_calls;
}
#endif

#if !defined(UPX_TEST_ELF_SHLIB_NO_INIT)
UPX_TEST_CONSTRUCTOR static void upx_test_elf_shlib_constructor(void) {
    ++upx_test_elf_shlib_ctor_calls;
}
#endif

UPX_TEST_EXPORT int upx_test_elf_shlib_legacy_count(void) {
    return upx_test_elf_shlib_legacy_calls;
}

UPX_TEST_EXPORT int upx_test_elf_shlib_ctor_count(void) {
    return upx_test_elf_shlib_ctor_calls;
}

UPX_TEST_EXPORT int upx_test_elf_shlib_init_total(void) {
    return upx_test_elf_shlib_legacy_calls + upx_test_elf_shlib_ctor_calls;
}

/* Returns 1 only after every configured initialization entry point has run. */
UPX_TEST_EXPORT int upx_test_elf_shlib_ready(void) {
    return upx_test_elf_shlib_legacy_calls + upx_test_elf_shlib_ctor_calls;
}

UPX_TEST_EXPORT int upx_test_elf_shlib_add(int a, int b) {
    return a + b;
}

UPX_TEST_EXPORT int upx_test_elf_shlib_mul(int a, int b) {
    return a * b;
}

UPX_TEST_EXPORT const char *upx_test_elf_shlib_tag(void) {
    return "upx-test-elf-shlib";
}

UPX_TEST_EXPORT const int upx_test_elf_shlib_exported_value = 1234;
