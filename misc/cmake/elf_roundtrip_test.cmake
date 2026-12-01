#
# UPX "CMake" build file; see https://cmake.org/
# Copyright (C) Markus Franz Xaver Johannes Oberhumer
#
# Integration test: ELF loading-layout round-trip contract.
#
# This registers the standalone bash suite under tests/elf_roundtrip/.
# The suite builds its own small ELF fixtures with the host toolchain
# and exercises pack / integrity (-t) / runtime behavior / unpack
# byte-reversibility across several ELF loading layouts, plus clear
# rejection of layouts that cannot satisfy the loading constraints.
#
# It only runs when the host can execute the produced fixtures
# (native Linux x86-64, with the kernel's i386 compat support for the
# ELF32 assembly fixture).

if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
    set(_upx_elf_roundtrip_script
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/elf_roundtrip/run_integration.sh")
    set(_upx_elf_roundtrip_work
        "${CMAKE_BINARY_DIR}/elf-roundtrip-work")

    upx_add_test(upx-elf-roundtrip
        bash "${_upx_elf_roundtrip_script}"
        --upx "$<TARGET_FILE:upx>"
        --work-dir "${_upx_elf_roundtrip_work}"
        --fixtures-dir "${_upx_elf_roundtrip_work}/fixtures")
    set_tests_properties(upx-elf-roundtrip PROPERTIES
        TIMEOUT 900
        LABELS "integration;elf;roundtrip")
endif()

# vim:set ft=cmake ts=4 sw=4 tw=0 et:
