# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

function(testsIntegrationTablesMain)
  generateTestsIntegrationTablesIntegrationtestshelper()
  generateTestsIntegrationTablesTestsTest()
endfunction()

function(generateTestsIntegrationTablesIntegrationtestshelper)
  add_osquery_library(tests_integration_tables_integrationtestshelper EXCLUDE_FROM_ALL helper.cpp)

  set(public_headers
    helper.h
  )

  generateIncludeNamespace(tests_integration_tables_integrationtestshelper "osquery/tests/integration/tables" "FILE_ONLY" ${public_headers})

  target_link_libraries(tests_integration_tables_integrationtestshelper PUBLIC
    osquery_cxx_settings
    osquery_database
    osquery_sql
    osquery_utils
    tests_helper
    thirdparty_boost
    thirdparty_googletest_headers
  )
endfunction()

function(generateTestsIntegrationTablesTestsTest)
  if(NOT DEFINED OSQUERY_INTEGRATION_TEST_SHARDS)
    include(ProcessorCount)
    ProcessorCount(integration_test_shards)

    if(integration_test_shards EQUAL 0)
      message(WARNING "Could not determine the processor count; using one integration test shard")
      set(integration_test_shards 1)
    endif()

    set(OSQUERY_INTEGRATION_TEST_SHARDS "${integration_test_shards}" CACHE STRING
      "Number of CTest shards for integration table tests; use 1 to disable sharding"
    )
  endif()

  if(NOT "${OSQUERY_INTEGRATION_TEST_SHARDS}" MATCHES "^[1-9][0-9]*$")
    message(FATAL_ERROR "OSQUERY_INTEGRATION_TEST_SHARDS must be a positive integer")
  endif()

  set(source_files
    ai_agent_skills.cpp
    carbon_black_info.cpp
    carves.cpp
    certificates.cpp
    chrome_extensions.cpp
    chrome_search_engines.cpp
    curl.cpp
    curl_certificate.cpp
    etc_hosts.cpp
    etc_protocols.cpp
    etc_services.cpp
    file.cpp
    firefox_addons.cpp
    groups.cpp
    hash.cpp
    interface_addresses.cpp
    interface_details.cpp
    jetbrains_plugins.cpp
    listening_ports.cpp
    logged_in_users.cpp
    npm_packages.cpp
    os_version.cpp
    osquery_events.cpp
    osquery_extensions.cpp
    osquery_flags.cpp
    osquery_info.cpp
    osquery_packs.cpp
    osquery_registry.cpp
    osquery_schedule.cpp
    platform_info.cpp
    process_memory_map.cpp
    process_open_sockets.cpp
    processes.cpp
    python_packages.cpp
    routes.cpp
    system_info.cpp
    time.cpp
    uptime.cpp
    user_groups.cpp
    users.cpp
    ssh_configs.cpp
    user_ssh_keys.cpp
    device_file.cpp
    device_hash.cpp
    device_partitions.cpp
    ycloud_instance_metadata.cpp
    vscode_extensions.cpp
    yara.cpp
    yara_events.cpp
  )

  if(NOT PLATFORM_LINUX OR OSQUERY_BUILD_ROOT_TESTS)
    list(APPEND source_files
      cpu_info.cpp
      gpu_metrics.cpp
      memory_devices.cpp
    )
  endif()

  if(TARGET_PROCESSOR STREQUAL "x86_64")
    list(APPEND source_files cpuid.cpp)
  endif()

  if(DEFINED PLATFORM_LINUX AND TARGET_PROCESSOR STREQUAL "aarch64")
    list(APPEND source_files cpu_features.cpp)
  endif()

  if(DEFINED PLATFORM_POSIX)
    set(platform_source_files
      acpi_tables.cpp
      augeas.cpp
      authorized_keys.cpp
      block_devices.cpp
      cpu_time.cpp
      crontab.cpp
      disk_encryption.cpp
      dns_resolvers.cpp
      docker_container_labels.cpp
      docker_container_mounts.cpp
      docker_container_networks.cpp
      docker_container_ports.cpp
      docker_container_processes.cpp
      docker_container_stats.cpp
      docker_containers.cpp
      docker_image_history.cpp
      docker_image_labels.cpp
      docker_image_layers.cpp
      docker_images.cpp
      docker_info.cpp
      docker_network_labels.cpp
      docker_networks.cpp
      docker_version.cpp
      docker_volume_labels.cpp
      docker_volumes.cpp
      file_events.cpp
      gpu_info.cpp
      hardware_events.cpp
      homebrew_packages.cpp
      interface_ipv6.cpp
      known_hosts.cpp
      last.cpp
      load_average.cpp
      magic.cpp
      memory_array_mapped_addresses.cpp
      memory_arrays.cpp
      memory_device_mapped_addresses.cpp
      memory_error_info.cpp
      mounts.cpp
      oem_strings.cpp
      pci_devices.cpp
      process_envs.cpp
      process_events.cpp
      process_open_files.cpp
      prometheus_metrics.cpp
      shell_history.cpp
      smbios_tables.cpp
      sshd_config.cpp
      sudoers.cpp
      suid_bin.cpp
      system_controls.cpp
      ulimit_info.cpp
      usb_devices.cpp
      user_events.cpp
    )

    list(APPEND source_files ${platform_source_files})
  endif()

  if(OSQUERY_BUILD_AWS AND(DEFINED PLATFORM_LINUX OR DEFINED PLATFORM_WINDOWS))
    list(APPEND source_files
      ec2_instance_metadata.cpp
      ec2_instance_tags.cpp
    )
  endif()

  if(DEFINED PLATFORM_LINUX)
    set(platform_source_files
      apt_sources.cpp
      arp_cache.cpp
      containerd_container_envs.cpp
      containerd_container_labels.cpp
      containerd_container_specs.cpp
      containerd_containers.cpp
      containerd_image_labels.cpp
      containerd_images.cpp
      containerd_namespace_labels.cpp
      containerd_namespaces.cpp
      containerd_snapshot_labels.cpp
      containerd_snapshots.cpp
      intel_me_info.cpp
      iptables.cpp
      kernel_info.cpp
      kernel_modules.cpp
      kernel_keys.cpp
      md_devices.cpp
      md_drives.cpp
      md_personalities.cpp
      memory_info.cpp
      memory_map.cpp
      msr.cpp
      flatpak_packages.cpp
      pacman_packages.cpp
      snap_packages.cpp
      portage_keywords.cpp
      portage_packages.cpp
      portage_use.cpp
      process_file_events.cpp
      process_namespaces.cpp
      process_open_pipes.cpp
      rpm_package_files.cpp
      deb_package_files.cpp
      rpm_packages.cpp
      secureboot_certificates.cpp
      selinux_events.cpp
      shadow.cpp
      shared_memory.cpp
      socket_events.cpp
      startup_items.cpp
      syslog_events.cpp
      systemd_units.cpp
      tpm_info.cpp
      yum_sources.cpp
    )

    if(OSQUERY_BUILD_ROOT_TESTS)
      list(APPEND platform_source_files
        secureboot.cpp
      )
    endif()

    if(OSQUERY_BUILD_DPKG)
      list(APPEND platform_source_files
        deb_packages.cpp
      )
    endif()

    list(APPEND source_files ${platform_source_files})
  elseif(DEFINED PLATFORM_MACOS)
    set(platform_source_files
      account_policy_data.cpp
      ad_config.cpp
      alf.cpp
      alf_exceptions.cpp
      alf_explicit_auths.cpp
      alf_services.cpp
      app_schemes.cpp
      apps.cpp
      arp_cache.cpp
      asl.cpp
      authorization_mechanisms.cpp
      authorizations.cpp
      battery.cpp
      browser_plugins.cpp
      certificate_trust_settings.cpp
      connected_displays.cpp
      crashes.cpp
      cups_destinations.cpp
      cups_jobs.cpp
      device_firmware.cpp
      disk_events.cpp
      event_taps.cpp
      extended_attributes.cpp
      fan_speed_sensors.cpp
      gatekeeper.cpp
      gatekeeper_approved_apps.cpp
      macports_packages.cpp
      ibridge.cpp
      iokit_devicetree.cpp
      iokit_registry.cpp
      kernel_extensions.cpp
      kernel_info.cpp
      kernel_panics.cpp
      keychain_acls.cpp
      keychain_items.cpp
      launchd.cpp
      launchd_overrides.cpp
      location_services.cpp
      managed_policies.cpp
      mdfind.cpp
      nfs_shares.cpp
      system_profiler.cpp
      nvram.cpp
      package_bom.cpp
      package_install_history.cpp
      package_receipts.cpp
      password_policy.cpp
      plist.cpp
      power_sensors.cpp
      preferences.cpp
      quicklook_cache.cpp
      running_apps.cpp
      safari_extensions.cpp
      sandboxes.cpp
      secureboot.cpp
      shared_folders.cpp
      sharing_preferences.cpp
      signature.cpp
      sip_config.cpp
      smc_keys.cpp
      startup_items.cpp
      system_extensions.cpp
      temperature_sensors.cpp
      time_machine_backups.cpp
      time_machine_destinations.cpp
      unified_log.cpp
      user_interaction_events.cpp
      virtual_memory_info.cpp
      wifi_networks.cpp
      wifi_status.cpp
      wifi_survey.cpp
      xprotect_entries.cpp
      xprotect_meta.cpp
      xprotect_reports.cpp
    )

    list(APPEND source_files ${platform_source_files})

  elseif(DEFINED PLATFORM_WINDOWS)
    set(platform_source_files
      appcompat_shims.cpp
      arp_cache.cpp
      authenticode.cpp
      autoexec.cpp
      background_activities_moderator.cpp
      battery.cpp
      bitlocker_info.cpp
      connectivity.cpp
      windows_firewall_rules.cpp
      chassis_info.cpp
      chocolatey_packages.cpp
      default_environment.cpp
      disk_info.cpp
      drivers.cpp
      gpu_info.cpp
      ie_extensions.cpp
      intel_me_info.cpp
      logon_sessions.cpp
      kernel_info.cpp
      kva_speculative_info.cpp
      logical_drives.cpp
      office_mru.cpp
      ntdomains.cpp
      ntfs_acl_permissions.cpp
      patches.cpp
      physical_disk_performance.cpp
      pipes.cpp
      powershell_events.cpp
      prefetch.cpp
      process_open_handles.cpp
      programs.cpp
      registry.cpp
      scheduled_tasks.cpp
      secureboot.cpp
      services.cpp
      shared_resources.cpp
      shellbags.cpp
      shimcache.cpp
      startup_items.cpp
      userassist.cpp
      video_info.cpp
      winbaseobj.cpp
      windows_crashes.cpp
      windows_events.cpp
      windows_eventlog.cpp
      windows_search.cpp
      windows_security_products.cpp
      windows_update_history.cpp
      wmi_bios_info.cpp
      wmi_cli_event_consumers.cpp
      wmi_event_filters.cpp
      wmi_filter_consumer_binding.cpp
      wmi_script_event_consumers.cpp
      deviceguard_status.cpp
      tpm_info.cpp
      security_profile_info.cpp
      recent_files.cpp
    )

    if(OSQUERY_BUILD_ETW)
      list(APPEND platform_source_files
      etw_process_events.cpp
      dns_lookup_events.cpp
      )
    endif()

    list(APPEND source_files ${platform_source_files})
  elseif(DEFINED PLATFORM_FREEBSD)
    set(platform_source_files
      fbsd_kmods.cpp
      pkg_packages.cpp
    )

    list(APPEND source_files ${platform_source_files})
  endif()

  add_osquery_executable(tests_integration_tables-test ${source_files})

  target_link_libraries(tests_integration_tables-test PRIVATE
    osquery_cxx_settings
    osquery_database
    osquery_events
    osquery_extensions
    osquery_extensions_implthrift
    osquery_remote_enroll_tlsenroll
    osquery_utils_conversions
    osquery_utils_info
    plugins_config_tlsconfig
    specs_tables
    tests_integration_tables_integrationtestshelper
    thirdparty_googletest
  )

  # The magic tests load the database the build compiles (TEST_MAGIC_DB),
  # which a build of only this target would otherwise not produce.
  if(DEFINED PLATFORM_POSIX)
    add_dependencies(tests_integration_tables-test generate_magic_db)
  endif()

  if(DEFINED PLATFORM_LINUX)
    set(root_test_name_list
      "memoryDevices.test_sanity"
      "Secureboot.test_sanity"
      "cpuInfo.test_sanity"
      "FileTests.test_namespace_constraint"
    )

    set(gtest_filter "")

    foreach(root_test_name ${root_test_name_list})
      if(NOT gtest_filter STREQUAL "")
        set(gtest_filter "${gtest_filter}:")
      endif()

      set(gtest_filter "${gtest_filter}${root_test_name}")
    endforeach()

    set(test_arguments "--gtest_filter=-${gtest_filter}")

    if(OSQUERY_BUILD_ROOT_TESTS)
      add_test(NAME tests_integration_tables_root-test
        COMMAND tests_integration_tables-test "--gtest_filter=${gtest_filter}"
      )

      set_tests_properties(tests_integration_tables_root-test PROPERTIES
        LABELS "root-required"
      )

      set_tests_properties(
        tests_integration_tables_root-test
        PROPERTIES ENVIRONMENT "TEST_CONF_FILES_DIR=${TEST_CONFIGS_DIR};TEST_MAGIC_DB=${CMAKE_BINARY_DIR}/magic.mgc"
      )
    endif()
  endif()

  set(integration_test_cost 60)
  if(DEFINED PLATFORM_WINDOWS)
    set(integration_test_cost 80)
  elseif(DEFINED PLATFORM_MACOS)
    set(integration_test_cost 75)
  endif()

  math(EXPR last_shard_index "${OSQUERY_INTEGRATION_TEST_SHARDS} - 1")
  foreach(shard_index RANGE 0 ${last_shard_index})
    set(test_name tests_integration_tables-test)
    if(shard_index GREATER 0)
      string(APPEND test_name "-shard-${shard_index}")
    endif()

    add_test(NAME "${test_name}"
      COMMAND tests_integration_tables-test ${test_arguments}
    )

    set(test_environment
      "TEST_CONF_FILES_DIR=${TEST_CONFIGS_DIR}"
      "TEST_MAGIC_DB=${CMAKE_BINARY_DIR}/magic.mgc"
    )
    if(OSQUERY_INTEGRATION_TEST_SHARDS GREATER 1)
      list(APPEND test_environment
        "GTEST_TOTAL_SHARDS=${OSQUERY_INTEGRATION_TEST_SHARDS}"
        "GTEST_SHARD_INDEX=${shard_index}"
      )
    endif()

    # Start integration shards early, even on fresh builds with no timing history.
    set_tests_properties("${test_name}" PROPERTIES
      ENVIRONMENT "${test_environment}"
      COST "${integration_test_cost}"
    )
  endforeach()
endfunction()

testsIntegrationTablesMain()
