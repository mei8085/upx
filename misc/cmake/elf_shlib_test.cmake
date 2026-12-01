#
# UPX "CMake" build file; see https://upx.github.io/
#
# Integration tests for packed ELF shared libraries.
#
# Contract being protected - initialization entry take-over, run-time loading
# and unpack restoration must agree with each other:
#   1. A successfully packed shared library still provides all of its exports,
#      and its original initialization entry points (DT_INIT and the
#      constructors in DT_INIT_ARRAY) run exactly once on the first dlopen(),
#      are not run again while the library stays loaded, and run exactly once
#      again after a full dlclose()/dlopen() cycle.  Initialization must be
#      neither skipped nor duplicated.
#   2. Unpacking restores the original file byte for byte.
#   3. An input that cannot satisfy this contract - a shared library without
#      any initialization entry point - is rejected with a clear diagnostic
#      and no output file, even with --force.
#***********************************************************************

# Shared libraries are only handled by the ELF back ends of UPX.
function(upx_elf_shlib_supported result_var)
    set(supported OFF)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux"
    AND NOT WIN32 AND NOT MINGW AND NOT CYGWIN AND NOT APPLE
    AND GNU_FRONTEND
    AND NOT CMAKE_CROSSCOMPILING)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|i[3-6]86|x86|aarch64|arm64|arm.*|mips.*|mipsel.*|riscv64)$")
            set(supported ON)
        endif()
    endif()
    set(${result_var} "${supported}" PARENT_SCOPE)
endfunction()

function(upx_elf_shlib_roundtrip tag target expected_legacy expected_ctor)
    # ARGN: pack options
    set(pack_options ${ARGN})
    set(emu "")
    if(DEFINED CMAKE_CROSSCOMPILING_EMULATOR)
        set(emu "${CMAKE_CROSSCOMPILING_EMULATOR}")
    endif()
    set(fo "--force-overwrite")
    set(wd "${CMAKE_CURRENT_BINARY_DIR}/XTesting/$<CONFIG>")
    set(input "$<TARGET_FILE:${target}>")
    set(loader "$<TARGET_FILE:upx-test-elf-shlib-loader>")
    set(packed "${wd}/upx-test-elf-shlib-${tag}-packed.so")
    set(unpacked "${wd}/upx-test-elf-shlib-${tag}-unpacked.so")

    # Run-time checks need a loader that can execute on the build host; the
    # packed/unpacked file checks below do not, so they stay enabled.
    set(can_run_shlib OFF)
    if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
        set(can_run_shlib ON)
    endif()

    if(can_run_shlib AND NOT UPX_CONFIG_DISABLE_RUN_UNPACKED_TEST)
        # Baseline: the fixture itself must behave as the expectations say.
        upx_add_test(upx-elf-shlib-load-original-${tag}
                     ${emu} "${loader}" "${input}" ${expected_legacy} ${expected_ctor})
    endif()

    upx_add_test(upx-elf-shlib-pack-${tag} upx ${pack_options} "${input}" ${fo} -o "${packed}")
    upx_add_test(upx-elf-shlib-test-${tag} upx -t "${packed}")
    upx_add_test(upx-elf-shlib-list-${tag} upx -l "${packed}")
    upx_add_test(upx-elf-shlib-fileinfo-${tag} upx --fileinfo "${packed}")
    upx_add_test(upx-elf-shlib-unpack-${tag} upx -d "${packed}" ${fo} -o "${unpacked}")
    # 2. the decompressed file must be byte-identical to the original input.
    upx_add_test(upx-elf-shlib-compare-${tag}
                 "${CMAKE_COMMAND}" -E compare_files "${input}" "${unpacked}")

    if(can_run_shlib AND NOT UPX_CONFIG_DISABLE_RUN_PACKED_TEST)
        # 1. exported functions and initialization contract of the packed library.
        upx_add_test(upx-elf-shlib-load-packed-${tag}
                     ${emu} "${loader}" "${packed}" ${expected_legacy} ${expected_ctor})
        upx_test_depends(upx-elf-shlib-load-packed-${tag} upx-elf-shlib-pack-${tag})
    endif()
    if(can_run_shlib AND NOT UPX_CONFIG_DISABLE_RUN_UNPACKED_TEST)
        upx_add_test(upx-elf-shlib-load-unpacked-${tag}
                     ${emu} "${loader}" "${unpacked}" ${expected_legacy} ${expected_ctor})
        upx_test_depends(upx-elf-shlib-load-unpacked-${tag} upx-elf-shlib-unpack-${tag})
    endif()

    foreach(action IN ITEMS test list fileinfo unpack)
        upx_test_depends(upx-elf-shlib-${action}-${tag} upx-elf-shlib-pack-${tag})
    endforeach()
    upx_test_depends(upx-elf-shlib-compare-${tag} upx-elf-shlib-unpack-${tag})

    set_tests_properties(upx-elf-shlib-pack-${tag} PROPERTIES COST 20)
endfunction()

function(upx_elf_shlib_test)
    set(wd "${CMAKE_CURRENT_BINARY_DIR}/XTesting/$<CONFIG>")
    set(fo "--force-overwrite")

    # Initialization layouts UPX must handle without changing the behavior:
    #   both      - normal build with start files (crt's INIT_ARRAY entries are
    #               present) plus our own DT_INIT (-Wl,-init) and our constructor
    #               in DT_INIT_ARRAY; both entry points are observable.
    #   init-only - our own DT_INIT only, no DT_INIT_ARRAY at all (-nostartfiles).
    # DT_INIT is supplied explicitly in both cases so that the test does not
    # depend on the C library's crti.o providing _init().
    upx_elf_shlib_roundtrip(both      upx-test-elf-shlib-both      1 1 -3)
    upx_elf_shlib_roundtrip(init-only upx-test-elf-shlib-init-only 1 0 -3)
    # Exercise the same contract with a different compression method.
    upx_elf_shlib_roundtrip(both-lzma upx-test-elf-shlib-both 1 1 -1 --lzma)

    # 3. A library without any initialization entry point cannot honor the
    #    contract; UPX must reject it - with and without --force, with a clear
    #    diagnostic, and without producing an output file.
    #    (The fixture is only inspected, never executed, so this also works
    #    when the fixture was cross-compiled and cannot run on the host.)
    set(noinit "$<TARGET_FILE:upx-test-elf-shlib-no-init>")
    set(reject_script "${CMAKE_CURRENT_SOURCE_DIR}/misc/cmake/elf_shlib_reject_test.cmake")
    upx_add_test(upx-elf-shlib-reject-no-init
                 "${CMAKE_COMMAND}" "-Dupx=$<TARGET_FILE:upx>" "-Dinput=${noinit}"
                 "-Doutput=${wd}/upx-test-elf-shlib-no-init-rejected.so"
                 -P "${reject_script}")
    upx_add_test(upx-elf-shlib-reject-no-init-force
                 "${CMAKE_COMMAND}" "-Dupx=$<TARGET_FILE:upx>" "-Dinput=${noinit}"
                 "-Doutput=${wd}/upx-test-elf-shlib-no-init-forced.so" -Dforce=ON
                 -P "${reject_script}")
endfunction()

# vim:set ft=cmake ts=4 sw=4 tw=0 et:
