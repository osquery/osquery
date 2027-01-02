# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

function(osqueryTablesApplicationsMain)
  if(OSQUERY_BUILD_TESTS)
    add_subdirectory("posix/tests")
    add_subdirectory("linux/tests")
    add_subdirectory("chrome/tests")
    add_subdirectory("tests")
  endif()

  generateOsqueryTablesApplications()
endfunction()

function(generateOsqueryTablesApplications)
  set(source_files
    chrome/chrome_extensions.cpp
    chrome/chrome_extension_content_scripts.cpp
    chrome/chrome_search_engines.cpp
    chrome/utils.cpp
    ai_agent_skills.cpp
    browser_firefox.cpp
    jetbrains_plugins.cpp
    vscode_extensions.cpp
  )

  if(DEFINED PLATFORM_POSIX)
    list(APPEND source_files
      posix/carbon_black.cpp
      posix/docker.cpp
      posix/prometheus_metrics.cpp
    )
  endif()

  if(DEFINED PLATFORM_LINUX)
    list(APPEND source_files
      linux/lxd.cpp
      linux/containerd.cpp
    )
  endif()

  if(DEFINED PLATFORM_MACOS)
    list(APPEND source_files
      darwin/browser_plugins.cpp
    )
  elseif(DEFINED PLATFORM_WINDOWS)
    list(APPEND source_files
      windows/carbon_black.cpp
      windows/office_mru.cpp
    )
  endif()

  add_osquery_library(osquery_tables_applications EXCLUDE_FROM_ALL
    ${source_files}
  )

  target_link_libraries(osquery_tables_applications PUBLIC
    osquery_cxx_settings
    osquery_config
    osquery_filesystem
    osquery_tables_system_systemtable
    osquery_utils
    osquery_utils_conversions
    osquery_utils_info
    osquery_utils_json
    plugins_config_parsers
    thirdparty_boost
    thirdparty_yaml-cpp
  )

  if(DEFINED PLATFORM_MACOS)
    target_link_libraries(osquery_tables_applications PRIVATE
      osquery_utils_plist
      osquery_utils_system_profiler
    )
  endif()

  set(public_header_files
    chrome/utils.h
    jetbrains_plugins.h
    vscode_extensions.h
  )

  if(DEFINED PLATFORM_LINUX)
    list(APPEND public_header_files
      linux/containerd.h
    )
  endif()

  if(DEFINED PLATFORM_POSIX)
    list(APPEND public_header_files
      posix/docker.h
      posix/prometheus_metrics.h
    )

    target_link_libraries(osquery_tables_applications PUBLIC
      osquery_remote_utility
    )
  endif()

  if(DEFINED PLATFORM_LINUX)
    # containerd.cpp needs gRPC and the generated containerd proto library.
    # PRIVATE: only containerd.cpp uses it, so the gRPC/protobuf include surface
    # must not leak to the rest of this target or its dependents.
    target_link_libraries(osquery_tables_applications PRIVATE
      osquery_proto_containerd
    )

    # containerd.cpp includes gRPC/protobuf/abseil headers that the osquery
    # toolchain's Clang warns on; scope the suppressions to this file.
    set_source_files_properties(
      linux/containerd.cpp
      PROPERTIES
      COMPILE_FLAGS "-Wno-gnu-zero-variadic-macro-arguments -Wno-gcc-compat -Wno-unknown-attributes -Wno-unknown-warning-option"
    )
  endif()

  generateIncludeNamespace(osquery_tables_applications "osquery/tables/applications" "FULL_PATH" ${public_header_files})

  if(DEFINED PLATFORM_POSIX)
    add_test(NAME osquery_tables_applications_posix_tests_dockertests-test COMMAND osquery_tables_applications_posix_tests_dockertests-test)
    add_test(NAME osquery_tables_applications_posix_tests_prometheusmetricstests-test COMMAND osquery_tables_applications_posix_tests_prometheusmetricstests-test)
  endif()

  if(DEFINED PLATFORM_LINUX)
    add_test(NAME osquery_tables_applications_linux_tests_containerdtests-test COMMAND osquery_tables_applications_linux_tests_containerdtests-test)
  endif()
endfunction()

osqueryTablesApplicationsMain()
