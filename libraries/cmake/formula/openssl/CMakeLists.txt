project(thirdparty_openssl)

set(OPENSSL_VERSION "3.6.5")
set(OPENSSL_ARCHIVE_SHA256 "a2157c2830efdec3788939b00c9b0638306d3f0bbb76dc4832ee503bb397df98")

set(OSQUERY_OPENSSL_ARCHIVE_PATH "" CACHE FILEPATH "Optional path to an openssl archive to use instead of downloading it")

option(OSQUERY_OPENSSL_BUILD_TESTS "Build the OpenSSL test suite and add an openssl-test target to run it. The osquery build never runs it" OFF)

include(ExternalProject)

function(opensslMain)

  set(common_options
    no-ssl3
    no-ssl3-method
    no-tls1
    no-tls1-method
    no-tls1_1
    no-tls1_1-method
    no-shared
    no-weak-ssl-ciphers
    no-comp
    no-docs
    enable-cms
  )

  # On Linux we use OpenSSL's perlasm with runtime CPUID dispatch, which
  # picks SHA-NI/AVX2/AES-NI when available and falls back to C otherwise.
  # Keep no-asm on other platforms where the toolchain may not have NASM
  # (Windows needs NASM on build machines) or where assembly has not been
  # validated (Darwin aarch64/x86_64 - out of scope for now, keep no-asm).
  if(NOT "${CMAKE_SYSTEM_NAME}" STREQUAL "Linux")
    list(APPEND common_options no-asm)
  endif()

  # The OpenSSL tests are not run by the osquery build, so they are not built
  # by default. OpenSSL disables its tests along with its apps (the openssl
  # program they drive), so both are needed to run them.
  if(NOT OSQUERY_OPENSSL_BUILD_TESTS)
    list(APPEND common_options
      no-tests
      no-apps
    )
  endif()

  add_library(thirdparty_openssl_ssl STATIC IMPORTED GLOBAL)
  add_library(thirdparty_openssl_crypto STATIC IMPORTED GLOBAL)

  if("${CMAKE_GENERATOR}" STREQUAL "Unix Makefiles")
    set(make_command "$(MAKE)")
  else()
    set(make_command "make")
  endif()

  if("${CMAKE_SYSTEM_NAME}" STREQUAL "Linux")
    set(configure_command
      "${CMAKE_COMMAND}" -E env "CC=${CMAKE_C_COMPILER}" "AR=${CMAKE_AR}"
      perl ./Configure linux-${TARGET_PROCESSOR}
        ${common_options}
        ${OSQUERY_FORMULA_CFLAGS}

        "--prefix=${install_prefix}"
        "--openssldir=${install_prefix}/etc/openssl"

        -fPIC
        --sysroot=${CMAKE_SYSROOT}
        -lunwind
        -lpthread
    )

    set(build_command
      "${CMAKE_COMMAND}" -E make_directory "${install_prefix}/etc/openssl" &&
      ${make_command} depend &&
      ${make_command}
    )

    set(install_command
      ${make_command} install_sw install_ssldirs
    )

    set(test_command
      ${make_command} test
    )

    if(TARGET_PROCESSOR STREQUAL "aarch64")
      set(lib_folder_name "lib")
    else()
      set(lib_folder_name "lib64")
    endif()

    set(openssl_libs
      "${install_prefix}/${lib_folder_name}/libssl.a"
      "${install_prefix}/${lib_folder_name}/libcrypto.a"
    )

    set_target_properties(thirdparty_openssl_ssl PROPERTIES IMPORTED_LOCATION
      "${install_prefix}/${lib_folder_name}/libssl.a"
    )
    set_target_properties(thirdparty_openssl_crypto PROPERTIES IMPORTED_LOCATION
      "${install_prefix}/${lib_folder_name}/libcrypto.a"
    )

  elseif("${CMAKE_SYSTEM_NAME}" STREQUAL "Darwin")
    set(platform_c_flags
      -fPIC
      -isysroot
      ${CMAKE_OSX_SYSROOT}
    )

    if(NOT "${CMAKE_OSX_DEPLOYMENT_TARGET}" STREQUAL "")
      list(APPEND platform_c_flags
        -mmacosx-version-min=${CMAKE_OSX_DEPLOYMENT_TARGET}
      )
    endif()

    if(TARGET_PROCESSOR STREQUAL "aarch64")
      set(target_name
        "darwin64-arm64-cc"
      )
    elseif(TARGET_PROCESSOR STREQUAL "x86_64")
      set(target_name
        "darwin64-x86_64-cc"
      )
    else()
      message(FATAL_ERROR "Unsupported target processor")
    endif()

    set(configure_command
      "${CMAKE_COMMAND}" -E env "CC=${CMAKE_C_COMPILER}" "AR=${CMAKE_AR}"
      perl ./Configure "${target_name}"
        ${common_options}
        ${OSQUERY_FORMULA_CFLAGS}

        "--prefix=${install_prefix}"
        "--openssldir=${install_prefix}/etc/openssl"

        enable-ec_nistp_64_gcc_128
        ${platform_c_flags}
    )

    # Don't be afraid to manually patch the build scripts; for some settings, there is no
    # other way.
    # see https://wiki.openssl.org/index.php/Compilation_and_Installation#Modifying_Build_Settings
    set(build_command
      /usr/bin/sed -i ".bak" "s+^CFLAGS=+CFLAGS=-isysroot ${CMAKE_OSX_SYSROOT} +g" "Makefile" &&
        "${CMAKE_COMMAND}" -E make_directory "${install_prefix}/etc/openssl" &&
        ${make_command} depend &&
        ${make_command}
    )

    set(install_command
      ${make_command} install_sw install_ssldirs
    )

    set(test_command
      ${make_command} test
    )

    set(openssl_libs
      "${install_prefix}/lib/libssl.a"
      "${install_prefix}/lib/libcrypto.a"
    )

    set_target_properties(thirdparty_openssl_ssl PROPERTIES IMPORTED_LOCATION
      "${install_prefix}/lib/libssl.a"
    )
    set_target_properties(thirdparty_openssl_crypto PROPERTIES IMPORTED_LOCATION
      "${install_prefix}/lib/libcrypto.a"
    )

  elseif("${CMAKE_SYSTEM_NAME}" STREQUAL "Windows")
    set(CMAKE_PREFIX_PATH "C:\\Strawberry\\perl\\bin")
    find_package(Perl REQUIRED)

    if("${TARGET_PROCESSOR}" STREQUAL "aarch64")
      set(OPENSSL_ARCH VC-WIN64-ARM)
    else()
      set(OPENSSL_ARCH VC-WIN64A)
    endif()

    set(configure_command
      "${CMAKE_COMMAND}" -E env
      "CFLAGS=${openssl_windows_env_cflags}"
      "CXXFLAGS=${openssl_windows_env_cflags}"
      "${PERL_EXECUTABLE}" Configure ${OPENSSL_ARCH}
      ${common_options}
    )

    get_filename_component(perl_bin_path "${PERL_EXECUTABLE}" DIRECTORY)

    string(REPLACE "/" "\\\\" perl_executable_path "${PERL_EXECUTABLE}")

    set(build_command
      "${CMAKE_COMMAND}" -E env "cmd.exe" "/C" "nmake PERL=${perl_executable_path}"
    )

    set(test_command
      "${CMAKE_COMMAND}" -E env "cmd.exe" "/C" "nmake PERL=${perl_executable_path} test"
    )

    set(install_command
      "${CMAKE_COMMAND}" -E make_directory "${install_prefix}/lib" &&
      "${CMAKE_COMMAND}" -E copy "./libssl.lib" "${install_prefix}/lib" &&
      "${CMAKE_COMMAND}" -E copy "./libcrypto.lib" "${install_prefix}/lib" &&
      "${CMAKE_COMMAND}" -E make_directory "${install_prefix}/include" &&
      "${CMAKE_COMMAND}" -E copy_directory "./include/openssl" "${install_prefix}/include/openssl" &&
      "${CMAKE_COMMAND}" -E remove "${install_prefix}/include/openssl/__DECC_INCLUDE_PROLOGUE.h"
                                   "${install_prefix}/include/openssl/__DECC_INCLUDE_EPILOGUE.h"
                                   "${install_prefix}/include/openssl/opensslconf.h.in"
    )

    set(openssl_libs
      "${install_prefix}/lib/libssl.lib"
      "${install_prefix}/lib/libcrypto.lib"
    )

    set_target_properties(thirdparty_openssl_ssl PROPERTIES IMPORTED_LOCATION
      "${install_prefix}/lib/libssl.lib"
    )
    set_target_properties(thirdparty_openssl_crypto PROPERTIES IMPORTED_LOCATION
      "${install_prefix}/lib/libcrypto.lib"
    )

  else()
    message(FATAL_ERROR "Unsupported system")
  endif()

  list(APPEND openssl_c_flags ${OSQUERY_FORMULA_CFLAGS})
  string(REPLACE ";" " " openssl_c_flags "${openssl_c_flags}")

  if("${OSQUERY_OPENSSL_ARCHIVE_PATH}" STREQUAL "")
    set(openssl_urls
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"
    )
  else()
    if(NOT EXISTS "${OSQUERY_OPENSSL_ARCHIVE_PATH}" OR IS_DIRECTORY "${OSQUERY_OPENSSL_ARCHIVE_PATH}")
      message(FATAL_ERROR "The path provided to the openssl archive is incorrect: ${OSQUERY_OPENSSL_ARCHIVE_PATH}")
    endif()

    set(openssl_urls "${OSQUERY_OPENSSL_ARCHIVE_PATH}")
  endif()

  ExternalProject_Add(openssl
    URL "${openssl_urls}"
    URL_HASH SHA256=${OPENSSL_ARCHIVE_SHA256}
    CONFIGURE_COMMAND ${configure_command}
    BUILD_COMMAND ${build_command}
    INSTALL_COMMAND ""
    BUILD_IN_SOURCE true
    EXCLUDE_FROM_ALL true
  )

  ExternalProject_Get_property(openssl SOURCE_DIR)

  ExternalProject_Add_Step(openssl custom_install
    COMMAND ${install_command}
    DEPENDEES build
    BYPRODUCTS ${openssl_libs}
    WORKING_DIRECTORY "${SOURCE_DIR}"
  )

  # Running the tests is a manual step, e.g. when updating OpenSSL: build the
  # openssl-test target. Some tests may be expected to fail with our options.
  if(OSQUERY_OPENSSL_BUILD_TESTS)
    ExternalProject_Add_Step(openssl test
      COMMAND ${test_command}
      DEPENDEES build
      WORKING_DIRECTORY "${SOURCE_DIR}"
      EXCLUDE_FROM_MAIN true
      ALWAYS true
      USES_TERMINAL true
    )
    ExternalProject_Add_StepTargets(openssl test)
  endif()

  add_library(thirdparty_openssl INTERFACE)

  add_dependencies(thirdparty_openssl_ssl openssl)
  add_dependencies(thirdparty_openssl_crypto openssl)

  target_include_directories(thirdparty_openssl INTERFACE "${install_prefix}/include")
  target_link_libraries(thirdparty_openssl INTERFACE
    thirdparty_openssl_ssl
    thirdparty_openssl_crypto
  )

  # Set compatibility to openssl 1.1.1 APIs until all the libraries are updated to work with openssl 3.x
  target_compile_definitions(thirdparty_openssl INTERFACE
    OPENSSL_API_COMPAT=10101
  )
endfunction()

opensslMain()
