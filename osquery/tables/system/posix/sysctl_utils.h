/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

// Only macOS has a sysctl() interface. glibc removed <sys/sysctl.h> and
// sysctl() in 2.32, and Linux removed the syscall in 5.5; Linux controls are
// read from /proc/sys instead.
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

#include <osquery/core/tables.h>

namespace osquery {
namespace tables {

#define CTL_MAX_VALUE 128

#ifndef CTL_DEBUG_MAXID
// The most components an oid constraint may have. macOS defines this; Linux
// keeps the value it had from glibc's CTL_MAXNAME (10).
#define CTL_DEBUG_MAXID 20
#endif

std::string stringFromMIB(const int* oid, size_t oid_size);

/// Must be implemented by the platform.
void genAllControls(QueryData& results,
                    const std::map<std::string, std::string>& config,
                    const std::string& subsystem);

/// Must be implemented by the platform.
void genControlInfo(int* oid,
                    size_t oid_size,
                    QueryData& results,
                    const std::map<std::string, std::string>& config);

/// Must be implemented by the platform.
void genControlInfoFromName(const std::string& name,
                            QueryData& results,
                            const std::map<std::string, std::string>& config);
}
}
