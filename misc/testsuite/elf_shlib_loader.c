/*
 * Dynamic loader for the UPX ELF shared-library integration tests.
 *
 * usage: elf_shlib_loader <library> <expected-legacy-inits> <expected-ctor-inits>
 *
 * The loader protects the shared-library initialization contract:
 *   1. dlopen() must succeed and every exported symbol must be resolvable
 *      ("the packed library still provides its exports").
 *   2. Each initialization entry point (DT_INIT and the constructor in
 *      DT_INIT_ARRAY) must run exactly once on the first load - not zero
 *      times (skipped) and not twice (duplicated).
 *   3. Loading the library a second time while it stays loaded must not run
 *      the initializers again.
 *   4. After a full dlclose() and a fresh dlopen() the library must again be
 *      initialized exactly once (not zero, not twice).
 *
 * Exit codes:
 *   0  success
 *   1  usage error
 *   2  dlopen() failed
 *   3  an exported symbol is missing
 *   4  initialization counts are wrong on first load
 *   5  an exported function returned a wrong result
 *   6  initialization ran again while the library stayed loaded
 *   7  the second concurrent load was not the same instance
 *   8  initialization counts are wrong after a reload
 */

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*int_fn_t)(void);
typedef int (*bin_fn_t)(int, int);
typedef const char *(*str_fn_t)(void);

typedef struct library_functions {
    int_fn_t legacy_count;
    int_fn_t ctor_count;
    int_fn_t init_total;
    int_fn_t ready;
    bin_fn_t add;
    bin_fn_t mul;
    str_fn_t tag;
    const int *exported_value;
} library_functions;

static int fail(int code, const char *message) {
    fprintf(stderr, "elf_shlib_loader: %s\n", message);
    return code;
}

static int resolve(void *handle, library_functions *functions) {
    functions->legacy_count =
        (int_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_legacy_count");
    functions->ctor_count =
        (int_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_ctor_count");
    functions->init_total =
        (int_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_init_total");
    functions->ready = (int_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_ready");
    functions->add = (bin_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_add");
    functions->mul = (bin_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_mul");
    functions->tag = (str_fn_t) (void (*)(void)) dlsym(handle, "upx_test_elf_shlib_tag");
    functions->exported_value =
        (const int *) dlsym(handle, "upx_test_elf_shlib_exported_value");
    return functions->legacy_count && functions->ctor_count && functions->init_total &&
                   functions->ready && functions->add && functions->mul && functions->tag &&
                   functions->exported_value
               ? 1
               : 0;
}

static int check_init_counts(const library_functions *functions, int expected_legacy,
                             int expected_ctor, const char *when) {
    const int expected_total = expected_legacy + expected_ctor;
    if (functions->legacy_count() != expected_legacy ||
        functions->ctor_count() != expected_ctor ||
        functions->init_total() != expected_total || functions->ready() != expected_total) {
        fprintf(stderr,
                "elf_shlib_loader: init mismatch %s: legacy=%d (want %d) ctor=%d (want %d) "
                "total=%d ready=%d (want %d)\n",
                when, functions->legacy_count(), expected_legacy, functions->ctor_count(),
                expected_ctor, functions->init_total(), functions->ready(), expected_total);
        return 4;
    }
    return 0;
}

static int check_exports(const library_functions *functions) {
    if (functions->add(2, 3) != 5 || functions->mul(6, 7) != 42)
        return fail(5, "exported arithmetic function returned a wrong result");
    if (strcmp(functions->tag(), "upx-test-elf-shlib") != 0)
        return fail(5, "exported constant string is wrong");
    if (*functions->exported_value != 1234)
        return fail(5, "exported constant value is wrong");
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4)
        return fail(1, "usage: elf_shlib_loader <library> <expected-legacy> <expected-ctor>");
    const char *path = argv[1];
    const int expected_legacy = atoi(argv[2]);
    const int expected_ctor = atoi(argv[3]);
    if (expected_legacy < 0 || expected_ctor < 0)
        return fail(1, "expected initialization counts must not be negative");

    library_functions functions;
    memset(&functions, 0, sizeof(functions));

    void *first = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!first) {
        fprintf(stderr, "elf_shlib_loader: dlopen failed: %s\n", dlerror());
        return 2;
    }
    if (!resolve(first, &functions))
        return fail(3, "an exported symbol is missing");
    {
        const int code = check_init_counts(&functions, expected_legacy, expected_ctor,
                                           "on first load");
        if (code)
            return code;
    }
    {
        const int code = check_exports(&functions);
        if (code)
            return code;
    }
    /* Export calls must not trigger initialization again. */
    if (check_init_counts(&functions, expected_legacy, expected_ctor, "after export calls"))
        return fail(6, "initialization ran again after calling exports");

    /* A concurrent second load must reuse the loaded instance and not re-run init. */
    void *second = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!second)
        return fail(7, "second concurrent dlopen failed");
    if (second != first)
        return fail(7, "second concurrent dlopen returned a different instance");
    if (check_init_counts(&functions, expected_legacy, expected_ctor,
                          "after a concurrent second load"))
        return fail(6, "initialization ran again on a concurrent second load");
    if (dlclose(second) != 0)
        return fail(7, "dlclose of the second reference failed");
    if (check_init_counts(&functions, expected_legacy, expected_ctor,
                          "after dropping the second reference"))
        return fail(6, "initialization ran again after dropping the second reference");

    /* Full dlclose() then reopen: the library must be initialized exactly once. */
    if (dlclose(first) != 0)
        return fail(7, "dlclose of the first reference failed");
    void *reloaded = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!reloaded) {
        fprintf(stderr, "elf_shlib_loader: reload dlopen failed: %s\n", dlerror());
        return 8;
    }
    memset(&functions, 0, sizeof(functions));
    if (!resolve(reloaded, &functions))
        return fail(3, "an exported symbol is missing after reload");
    if (check_init_counts(&functions, expected_legacy, expected_ctor, "after reload"))
        return 8;
    {
        const int code = check_exports(&functions);
        if (code)
            return code;
    }
    const int final_legacy = functions.legacy_count();
    const int final_ctor = functions.ctor_count();
    const int final_total = functions.init_total();
    if (final_legacy != expected_legacy || final_ctor != expected_ctor ||
        final_total != expected_legacy + expected_ctor)
        return fail(8, "initialization counts changed after reload");
    if (dlclose(reloaded) != 0)
        return fail(8, "dlclose after reload failed");

    printf("ok legacy=%d ctor=%d total=%d\n", final_legacy, final_ctor, final_total);
    return 0;
}
