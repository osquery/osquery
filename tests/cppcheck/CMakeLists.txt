# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

include(ProcessorCount)

function(cppcheckMain)
  find_package(cppcheck)
  if(NOT CPPCHECK_FOUND)
    message(STATUS "cppcheck: The executable was not found")
    return()
  endif()

  if(NOT CMAKE_EXPORT_COMPILE_COMMANDS)
    message(STATUS "cppcheck: CMAKE_EXPORT_COMPILE_COMMANDS must be enabled")
    return()
  endif()

  message(STATUS "cppcheck: Enabled with ${CPPCHECK_EXECUTABLE}")

  ProcessorCount(job_count)
  math(EXPR job_count "${job_count} + 1")
  set(multithread_options
    -j ${job_count}
  )

  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/suppressions_list.txt"
    cppcheck_suppressions_list
  )

  string(REPLACE "\n" ", " cppcheck_suppressions_list "${cppcheck_suppressions_list}")

  # These folders will not be analyzed, greatly increasing the analysis speed;
  # this only works for source files, while included headers will still cause warnings,
  # which will be covered by the suppression list.
  set(ignored_folders
    -i "*/libraries/*"
    -i "*/libs/src/*"
    -i "*/installed_formulas/*"
    -i "*/openssl/*"
  )

  # We don't care if multithreading disables the unusedFunction check, since that would turn off
  # suppressions (and we don't want to waste time analyzing the source modules)
  if(DEFINED PLATFORM_WINDOWS)
    set(cppcheck_platform "win64")
  else()
    set(cppcheck_platform "unix64")
  endif()

  set(cppcheck_build_dir "${CMAKE_BINARY_DIR}/cppcheck-build-dir-${CMAKE_BUILD_TYPE}")

  set(platform_libraries)
  if(DEFINED PLATFORM_POSIX)
    list(APPEND platform_libraries "--library=${CMAKE_CURRENT_SOURCE_DIR}/libraries/posix.cfg")
  endif()
  if(DEFINED PLATFORM_MACOS)
    list(APPEND platform_libraries "--library=${CMAKE_CURRENT_SOURCE_DIR}/libraries/darwin.cfg")
  endif()

  set(platform_options)
  if(DEFINED PLATFORM_LINUX)
    if(TARGET_PROCESSOR STREQUAL "x86_64")
      list(APPEND platform_options "-D__x86_64__=1")
    elseif(TARGET_PROCESSOR STREQUAL "aarch64")
      list(APPEND platform_options "-D__aarch64__=1")
    endif()
  endif()
  if(DEFINED PLATFORM_WINDOWS)
    collectInterfaceOptionsFromTarget(
      TARGET osquery_cxx_settings
      DEFINES windows_definitions
    )
    foreach(definition IN LISTS windows_definitions)
      list(APPEND platform_options "$<$<BOOL:${definition}>:-D${definition}>")
    endforeach()
    list(APPEND platform_options "-DNTDDI_VERSION=0x06010000")
    list(APPEND platform_libraries "--library=${CMAKE_CURRENT_SOURCE_DIR}/libraries/windows.cfg")
  endif()

  add_custom_target(
    cppcheck
    COMMAND "${CMAKE_COMMAND}" -E echo "Suppression list: '${cppcheck_suppressions_list}'"
    COMMAND "${OSQUERY_PYTHON_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/filter_compile_commands.py"
            "${CMAKE_BINARY_DIR}/compile_commands.json"
            "${CMAKE_BINARY_DIR}/compile_commands.cppcheck.json"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${cppcheck_build_dir}"
    COMMAND cppcheck::cppcheck "--suppressions-list=${CMAKE_CURRENT_SOURCE_DIR}/suppressions_list.txt"
            "--library=${CMAKE_CURRENT_SOURCE_DIR}/libraries/googletest.cfg"
            "--library=${CMAKE_CURRENT_SOURCE_DIR}/libraries/gnu_attributes.cfg"
            ${platform_libraries}
            ${platform_options}
            ${multithread_options}
            --enable=all "--platform=${cppcheck_platform}"
            "--cppcheck-build-dir=${cppcheck_build_dir}"
            "--checkers-report=${CMAKE_BINARY_DIR}/cppcheck-checkers-report.txt"
            --std=c++17
            "--project=${CMAKE_BINARY_DIR}/compile_commands.cppcheck.json"
            "--template={file}:{line}:{column}: {severity}: {message} [{id}]"
            ${ignored_folders}
            --quiet
    COMMAND "${CMAKE_COMMAND}" -E cat "${CMAKE_BINARY_DIR}/cppcheck-checkers-report.txt"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    COMMENT "Running Cppcheck ${CPPCHECK_VERSION_STRING}"
    COMMAND_EXPAND_LISTS
    VERBATIM
  )

  # Analyze the generated table callers without compiling the table libraries.
  # Include prepare_for_ide to generate namespace header symlinks for all targets.
  add_dependencies(cppcheck
    codegen_native_tables_sources
    codegen_foreign_tables_sources
    osquery_rows_processes_header
    prepare_for_ide
  )
endfunction()

cppcheckMain()
