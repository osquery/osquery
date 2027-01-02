
if(DEFINED PLATFORM_POSIX)
  if(DEFINED PLATFORM_LINUX)
    include(CheckPIESupported)
    check_pie_supported()
    if(NOT CMAKE_C_LINK_PIE_SUPPORTED OR NOT CMAKE_CXX_LINK_PIE_SUPPORTED)
        message(FATAL_ERROR "The linker for the current compiler does not support -fPIE or -pie")
    endif()
  endif()

  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# The function creates the osquery_<c|cxx>_settings targets with compiler and linker flags
# for internal targets and <c|cxx>_settings for any other target to use as a base.
#
# Flags are first grouped by their platform (POSIX, LINUX, MACOS, WINDOWS),
# then by their language ("c", "cxx" and "common" for both),
# then by their type ("compile_options", "defines" etc) and last
# if they are used only on our own targets (the ones with osquery_ prefix),
# or also with third party libraries targets (the ones without).
function(setupBuildFlags)
  add_library(cxx_settings INTERFACE)
  add_library(c_settings INTERFACE)

  target_compile_features(cxx_settings INTERFACE cxx_std_17)

  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(cxx_settings INTERFACE
      "SHELL:-Xclang -fno-pch-timestamp"
    )
  endif()

  # There's no specific C11 conformance on MSVC
  # and recent versions of CMake add the /std:c11 flag to the command line
  # which makes librdkafka compilation fail due to _Thread_local not being defined,
  # even if it's a C11 keyword.
  # For some reason the compiler does not complain about the incorrect flag.
  if(NOT DEFINED PLATFORM_WINDOWS)
    target_compile_features(c_settings INTERFACE c_std_11)
  endif()

  if(DEFINED PLATFORM_POSIX)

    set(posix_common_compile_options
      -Qunused-arguments
      -Wno-shadow-field
      -Wall
      -Wextra
      -Wno-unused-local-typedef
      -Wno-deprecated-register
      -Wno-unknown-warning-option
      -Wstrict-aliasing
      -Wno-missing-field-initializers
      -Wchar-subscripts
      -Wpointer-arith
      -Wformat
      -Wformat-security
      -Werror=format-security
      -Wuseless-cast
      -Wno-zero-length-array
      -Wno-unused-parameter
      -Wno-gnu-case-range
      -fpermissive
      -fstack-protector-all
      -fdata-sections
      -ffunction-sections
      -fvisibility=hidden
      -fvisibility-inlines-hidden
      -fno-limit-debug-info
      -pipe
      -pedantic
      -pthread
    )

    if(NOT "${CMAKE_BUILD_TYPE}" STREQUAL "Debug")
      # Fortified libc calls require optimization, so they are not enabled in
      # Debug builds. Undefine first to override any default level (the macOS
      # SDK defaults to 2) without a redefinition warning. C libraries that do
      # not support level 3 (macOS, older glibc) treat it as level 2.
      list(APPEND posix_common_compile_options
        -U_FORTIFY_SOURCE
        -D_FORTIFY_SOURCE=3
      )
    endif()

    set(osquery_posix_common_defines
      POSIX=1
      OSQUERY_POSIX=1
    )

    set(posix_common_link_options)
    set(posix_common_defines)

    set(posix_cxx_compile_options
      -Wno-c++11-extensions
      -Woverloaded-virtual
      -Wnon-virtual-dtor
      -Weffc++
    )

    set(posix_cxx_link_options
      -ldl
    )

    set(posix_c_compile_options
      -Wno-c99-extensions
    )

    if(OSQUERY_ENABLE_ADDRESS_SANITIZER)
      list(APPEND posix_common_compile_options
        -fsanitize=address
      )
      list(APPEND posix_common_link_options
        -fsanitize=address
      )
    endif()

    if(OSQUERY_ENABLE_THREAD_SANITIZER)
      list(APPEND posix_common_compile_options
        -fsanitize=thread
      )

      list(APPEND posix_common_link_options
        -fsanitize=thread
      )
    endif()

    if(OSQUERY_ENABLE_LEAK_SANITIZER)
      list(APPEND posix_common_compile_options
        -fsanitize=leak
      )
      list(APPEND posix_common_link_options
        -fsanitize=leak
      )
    endif()

    if(OSQUERY_ENABLE_ADDRESS_SANITIZER OR OSQUERY_ENABLE_THREAD_SANITIZER OR OSQUERY_ENABLE_LEAK_SANITIZER)
      # Get more precise stack traces
      list(APPEND posix_common_compile_options
        -fno-omit-frame-pointer
      )
    endif()

    target_compile_options(cxx_settings INTERFACE
      ${posix_common_compile_options}
      ${posix_cxx_compile_options}
    )

    # Check the accesses to standard library containers at run time: an
    # out-of-range index of a std::vector or a std::string stops the program
    # instead of reading or writing other memory. Each standard library ignores
    # the macros of the others.
    target_compile_definitions(cxx_settings INTERFACE
      _GLIBCXX_ASSERTIONS
      _LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST
    )
    # libc++ has _LIBCPP_HARDENING_MODE since version 18. In the libc++ 11 of
    # the osquery toolchain, _LIBCPP_DEBUG=0 turns on the cheap checks.
    if(DEFINED PLATFORM_LINUX AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 15)
      target_compile_definitions(cxx_settings INTERFACE
        _LIBCPP_DEBUG=0
      )
    endif()

    target_link_options(cxx_settings INTERFACE
      ${posix_common_link_options}
      ${posix_cxx_link_options}
    )
    target_link_libraries(cxx_settings INTERFACE
      ${posix_cxx_libraries}
    )

    target_compile_options(c_settings INTERFACE
      ${posix_common_compile_options}
      ${posix_c_compile_options}
    )

    target_link_options(c_settings INTERFACE
      ${posix_common_link_options}
    )

    list(APPEND osquery_defines
      ${osquery_posix_common_defines}
      ${posix_common_defines}
    )

    if(DEFINED PLATFORM_LINUX)
      set(osquery_linux_common_defines
        LINUX=1
        OSQUERY_LINUX=1
        OSQUERY_BUILD_DISTRO="centos7"
        OSQUERY_BUILD_PLATFORM="linux"
      )

      set(osquery_linux_common_link_options
        -Wl,-z,relro,-z,now
        -Wl,--build-id=sha1
        -Wl,--gc-sections
      )

      set(linux_common_compile_options)

      # Control-flow integrity: Intel CET (IBT and shadow stack) on x86_64,
      # and PAC/BTI on aarch64.
      if("${TARGET_PROCESSOR}" STREQUAL "x86_64")
        list(APPEND linux_common_compile_options -fcf-protection=full)
      elseif("${TARGET_PROCESSOR}" STREQUAL "aarch64")
        list(APPEND linux_common_compile_options -mbranch-protection=standard)
      endif()

      set(linux_cxx_link_options
        --no-undefined
        -lresolv
        -pthread
      )

      set(linux_cxx_link_libraries
        rt
        dl
      )

      if(OSQUERY_BUILD_FUZZERS)
        list(APPEND linux_common_compile_options
          -fsanitize=fuzzer-no-link
          -fsanitize-coverage=edge,indirect-calls
        )

        list(APPEND osquery_linux_common_defines
          OSQUERY_IS_FUZZING
        )
      endif()

      list(APPEND osquery_defines
        ${osquery_linux_common_defines}
      )

      target_compile_options(cxx_settings INTERFACE
        ${linux_common_compile_options}
      )

      target_link_options(cxx_settings INTERFACE
        ${osquery_linux_common_link_options}
        ${linux_cxx_link_options}
      )

      target_link_libraries(cxx_settings INTERFACE
        ${linux_cxx_link_libraries}
      )

      target_compile_options(c_settings INTERFACE
        ${linux_common_compile_options}
      )

      target_link_options(c_settings INTERFACE
        ${osquery_linux_common_link_options}
      )

    elseif(DEFINED PLATFORM_MACOS)
      set(macos_cxx_compile_options
        -fobjc-arc
        -Wabi-tag
      )

      set(macos_cxx_link_options
        -stdlib=libc++
        -lresolv
        -Wl,-dead_strip
        # Release builds carry no debug info, so drop the local symbols too
        "$<$<CONFIG:Release>:-Wl,-x>"
      )

      set(macos_cxx_link_libraries
        iconv
        cups
        bsm
        xar
        c++abi
        "-framework AppKit"
        "-framework Foundation"
        "-framework CoreServices"
        "-framework CoreFoundation"
        "-framework CoreLocation"
        "-framework CoreWLAN"
        "-framework CoreGraphics"
        "-framework DiskArbitration"
        "-framework IOKit"
        "-framework OpenDirectory"
        "-framework Security"
        "-framework ServiceManagement"
        "-framework SystemConfiguration"
        "-weak_framework OSLog"
      )

      set(osquery_macos_common_defines
        APPLE=1
        DARWIN=1
        BSD=1
        OSQUERY_DARWIN=1
        OSQUERY_BUILD_PLATFORM="darwin"
        OSQUERY_BUILD_DISTRO="10.14"
      )

      target_compile_options(cxx_settings INTERFACE
        ${macos_cxx_compile_options}
      )
      target_link_options(cxx_settings INTERFACE
        ${macos_cxx_link_options}
      )
      target_link_libraries(cxx_settings INTERFACE
        ${macos_cxx_link_libraries}
      )

      list(APPEND osquery_defines ${osquery_macos_common_defines})
    else()
      message(FATAL_ERROR "Platform not supported!")
    endif()

    if(OSQUERY_NO_DEBUG_SYMBOLS AND
      ("${CMAKE_BUILD_TYPE}" STREQUAL "Debug" OR
       "${CMAKE_BUILD_TYPE}" STREQUAL "RelWithDebInfo"))
      target_compile_options(cxx_settings INTERFACE -g0)
      target_compile_options(c_settings INTERFACE -g0)
    endif()
  elseif(DEFINED PLATFORM_WINDOWS)

    set(windows_common_compile_options
      "$<$<OR:$<CONFIG:Debug>,$<CONFIG:RelWithDebInfo>>:/Gs;/GS>"
      "$<$<CONFIG:Debug>:/Od;/UNDEBUG>$<$<NOT:$<CONFIG:Debug>>:/Ot>"
      /guard:cf
      /bigobj
    )

    set(osquery_windows_compile_options
      /W3
    )

    set(windows_common_link_options
      /SUBSYSTEM:CONSOLE
      ntdll.lib
      ole32.lib
      oleaut32.lib
      ws2_32.lib
      iphlpapi.lib
      netapi32.lib
      rpcrt4.lib
      shlwapi.lib
      version.lib
      wtsapi32.lib
      wbemuuid.lib
      secur32.lib
      taskschd.lib
      dbghelp.lib
      dbgeng.lib
      bcrypt.lib
      crypt32.lib
      wintrust.lib
      setupapi.lib
      advapi32.lib
      userenv.lib
      wevtapi.lib
      shell32.lib
      gdi32.lib
      mswsock.lib
      comsuppw.lib
      SearchSDK.lib
    )

    # Exploit mitigations. ASLR (with high-entropy 64-bit addresses) and DEP
    # are linker defaults, but are stated explicitly so they cannot be dropped
    # silently. Control Flow Guard must be given to the linker as well as the
    # compiler to take effect.
    list(APPEND windows_common_link_options
      /DYNAMICBASE
      /HIGHENTROPYVA
      /NXCOMPAT
      /guard:cf
    )

    # /CETCOMPAT (CET shadow stacks) is not enabled: on x64, Boost.Context uses
    # the fcontext backend, whose stack switching violates the shadow stack.

    if(OSQUERY_ENABLE_INCREMENTAL_LINKING)
      list(APPEND windows_common_link_options
        /INCREMENTAL
      )
    else()
      list(APPEND windows_common_link_options
        /INCREMENTAL:NO
      )
    endif()

    set(osquery_windows_common_defines
      WIN32=1
      WINDOWS=1
      WIN32_LEAN_AND_MEAN
      OSQUERY_WINDOWS=1
      OSQUERY_BUILD_PLATFORM="windows"
      OSQUERY_BUILD_DISTRO="10"
      BOOST_CONFIG_SUPPRESS_OUTDATED_MESSAGE=1
      UNICODE
      _UNICODE
    )

    set(windows_common_defines
      "$<$<NOT:$<CONFIG:Debug>>:NDEBUG>"
      _WIN32_WINNT=_WIN32_WINNT_WIN7
      NTDDI_VERSION=NTDDI_WIN7
      # VS2022 warns about this; the AWS SDK uses this non standard extension.
      # Updating the SDK and switching to C++20 should fix this.
      _SILENCE_STDEXT_ARR_ITERS_DEPRECATION_WARNING
    )

    set(windows_cxx_compile_options
      /Zc:inline-
    )

    set(windows_cxx_defines
      BOOST_ALL_NO_LIB
      BOOST_ALL_STATIC_LINK
    )

    # Check the accesses to standard library containers at run time, see the
    # comment for POSIX above. Visual Studio 2022 17.14 has replaced
    # _CONTAINER_DEBUG_LEVEL and stops with an error if it is defined.
    if(MSVC_VERSION GREATER_EQUAL 1944)
      list(APPEND windows_cxx_defines _MSVC_STL_HARDENING=1)
    else()
      list(APPEND windows_cxx_defines _CONTAINER_DEBUG_LEVEL=1)
    endif()

    if(OSQUERY_BUILD_FUZZERS)
      list(APPEND windows_common_compile_options
        /fsanitize=fuzzer
      )

      list(APPEND osquery_windows_common_defines
        OSQUERY_IS_FUZZING
      )
    endif()

    if(OSQUERY_ENABLE_ADDRESS_SANITIZER)
      list(APPEND windows_common_compile_options
        /fsanitize=address
      )
    endif()

    target_compile_options(cxx_settings INTERFACE
      ${windows_common_compile_options}
      ${windows_cxx_compile_options}
    )
    target_compile_definitions(cxx_settings INTERFACE
      ${windows_common_defines}
      ${windows_cxx_defines}
    )
    target_link_options(cxx_settings INTERFACE
      ${windows_common_link_options}
    )

    target_compile_options(c_settings INTERFACE
      ${windows_common_compile_options}
    )
    target_compile_definitions(c_settings INTERFACE
      ${windows_common_defines}
    )
    target_link_options(c_settings INTERFACE
      ${windows_common_link_options}
    )

    list(APPEND osquery_defines ${osquery_windows_common_defines})
    list(APPEND osquery_compile_options ${osquery_windows_compile_options})

    # Remove some flags from the default ones to avoid "overriding" warnings or unwanted results.
    string(REPLACE "/MD" "/MT" CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE}")
    string(REPLACE "/MD" "/MT" CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
    string(REPLACE "/MD" "/MT" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
    string(REPLACE "/MD" "/MT" CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO}")

    string(REPLACE "/EHsc" "/EHs" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

    string(REPLACE "/W3" "" CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
    string(REPLACE "/W3" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

    overwrite_cache_variable("CMAKE_C_FLAGS_RELEASE" STRING "${CMAKE_C_FLAGS_RELEASE}")
    overwrite_cache_variable("CMAKE_C_FLAGS_RELWITHDEBINFO" STRING "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
    overwrite_cache_variable("CMAKE_CXX_FLAGS_RELEASE" STRING "${CMAKE_CXX_FLAGS_RELEASE}")
    overwrite_cache_variable("CMAKE_CXX_FLAGS_RELWITHDEBINFO" STRING "${CMAKE_CXX_FLAGS_RELWITHDEBINFO}")
    overwrite_cache_variable("CMAKE_C_FLAGS" STRING "${CMAKE_C_FLAGS}")
    overwrite_cache_variable("CMAKE_CXX_FLAGS" STRING "${CMAKE_CXX_FLAGS}")
  else()
    message(FATAL_ERROR "Platform not supported!")
  endif()

  add_library(osquery_cxx_settings INTERFACE)
  target_link_libraries(osquery_cxx_settings INTERFACE
    cxx_settings
  )

  target_compile_options(osquery_cxx_settings INTERFACE
    ${osquery_compile_options}
  )

  target_compile_definitions(osquery_cxx_settings INTERFACE
    ${osquery_defines}
  )


  add_library(osquery_c_settings INTERFACE)
  target_link_libraries(osquery_c_settings INTERFACE
    c_settings
  )

  target_compile_options(osquery_c_settings INTERFACE
    ${osquery_compile_options}
  )

  target_compile_definitions(osquery_c_settings INTERFACE
    ${osquery_defines}
  )

endfunction()

setupBuildFlags()
