# SPDX-License-Identifier: MIT
# Can also be included directly in a consumer project, including ESP-IDF.
set_property(GLOBAL PROPERTY PEM_DEVICE_TOOLS_DIR "${CMAKE_CURRENT_LIST_DIR}")

function(pem_generate_device_files)
    cmake_parse_arguments(PARAM "" "HEADER;OUTPUT;TARGET;DATE" "" ${ARGN})
    if(NOT PARAM_HEADER OR NOT PARAM_OUTPUT OR PARAM_UNPARSED_ARGUMENTS)
        message(FATAL_ERROR "Use pem_generate_device_files(HEADER <file> OUTPUT <dir> [TARGET <name>] [DATE <YYYYMMDD>])")
    endif()
    # A standalone include defaults to both formats unless explicitly disabled.
    if(DEFINED PEM_ENABLE_PROFINET AND NOT PEM_ENABLE_PROFINET)
        if(DEFINED PEM_ENABLE_ETHERNETIP AND NOT PEM_ENABLE_ETHERNETIP)
            return()
        endif()
        set(format eds)
    elseif(DEFINED PEM_ENABLE_ETHERNETIP AND NOT PEM_ENABLE_ETHERNETIP)
        set(format gsdml)
    else()
        set(format all)
    endif()
    if(NOT PARAM_TARGET)
        set(PARAM_TARGET pem_device_files)
    endif()
    if(PARAM_DATE)
        set(date_option --date "${PARAM_DATE}")
    else()
        set(date_option "")
    endif()
    find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
    get_property(tools GLOBAL PROPERTY PEM_DEVICE_TOOLS_DIR)
    get_filename_component(header "${PARAM_HEADER}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    get_filename_component(dir "${PARAM_OUTPUT}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
    # Filenames include the vendor, product and date chosen by the generator.
    # Run on each requested build, including after a generated file was removed.
    add_custom_target(${PARAM_TARGET} ALL
        COMMAND "${Python3_EXECUTABLE}" -B "${tools}/generate.py" ${format} --hpp "${header}" --output "${dir}" ${date_option}
        DEPENDS "${header}" "${tools}/generate.py"
        COMMENT "Generating PEM device files (${format}) from ${header}"
        VERBATIM)
endfunction()
