#
# UPX "CMake" build file; see https://cmake.org/
# Copyright (C) Markus Franz Xaver Johannes Oberhumer
#

#***********************************************************************
# test section: ELF compressed-block structure contract
#
# These integration tests assert the security contract for untrusted
# packed Linux ELF inputs:
#   - files whose compressed block structure (l_info / p_info / b_info /
#     trailing PackHeader) cannot be safely interpreted are rejected by
#     the full check/de-compress path under every option vector, and a
#     failed de-compression leaves no reconstructed or temporary file;
#   - legitimately packed fixtures still check and restore to a valid,
#     byte-identical ELF.
#
# The fixtures are built and packed locally at test time from the C
# sources in misc/testsuite/elf_block_contract; nothing is downloaded.
# Only meaningful on a native (or emulated) Linux host.
#***********************************************************************

function(upx_elf_block_contract_test)

set(_dir "${CMAKE_CURRENT_SOURCE_DIR}/misc/testsuite/elf_block_contract")
set(_driver "${_dir}/elf_block_contract_test.sh")

upx_add_test(upx-elf-block-contract
    bash "${_driver}"
)
set_tests_properties(upx-elf-block-contract PROPERTIES
    ENVIRONMENT "upx_exe=$<TARGET_FILE:upx>;CC=${CMAKE_C_COMPILER}"
    LABELS "elf-block-contract"
)

endfunction()

# vim:set ft=cmake ts=4 sw=4 tw=0 et:
