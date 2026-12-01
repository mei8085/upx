#
# UPX "CMake" build file; see https://upx.github.io/
#
# Helper CMake script for the ELF shared-library integration tests.
#
# Runs UPX on an input that must be rejected because its initialization
# contract cannot be preserved, and asserts all three parts of "a clear
# rejection":
#   - UPX exits with a non-zero status,
#   - the diagnostic mentions the missing initialization entry point,
#   - no output file is produced.
#
# usage: cmake -Dupx=<upx-executable> -Dinput=<library> -Doutput=<file>
#              [-Dforce=ON] -P elf_shlib_reject_test.cmake
#

foreach(var IN ITEMS upx input output)
    if(NOT DEFINED ${var} OR "${${var}}" STREQUAL "")
        message(FATAL_ERROR "elf_shlib_reject_test.cmake: '${var}' is not set")
    endif()
endforeach()

file(REMOVE "${output}")
set(args "${upx}")
if(DEFINED force AND force)
    list(APPEND args --force)
endif()
list(APPEND args --no-color "${input}" --force-overwrite -o "${output}")

execute_process(
    COMMAND ${args}
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output_text
    ERROR_VARIABLE error_text
)
set(combined_text "${output_text}\n${error_text}")

if(result EQUAL 0)
    message(FATAL_ERROR
        "UPX accepted an input whose initialization contract cannot be preserved:\n${combined_text}")
endif()
if(NOT combined_text MATCHES "need[^;\n]*DT_INIT")
    message(FATAL_ERROR
        "UPX did not emit the expected 'need ... DT_INIT' diagnostic:\n${combined_text}")
endif()
if(EXISTS "${output}")
    message(FATAL_ERROR
        "UPX created an output file although it rejected the input: ${output}")
endif()

message(STATUS "rejected as expected (exit status ${result}); no output file created")

# vim:set ft=cmake ts=4 sw=4 tw=0 et:
