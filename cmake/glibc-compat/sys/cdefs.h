/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#pragma once

#include_next <sys/cdefs.h>

/* glibc 2.17 mistakes Clang for old GCC, causing fortified wrappers to recurse.
 */
#if defined(__cplusplus) && defined(__clang__) && defined(__GLIBC__) &&        \
    __GLIBC__ == 2 && __GLIBC_MINOR__ == 17
#undef __extern_inline
#undef __extern_always_inline
#define __extern_inline extern __inline __attribute__((__gnu_inline__))
#define __extern_always_inline                                                 \
  extern __always_inline __attribute__((__gnu_inline__))
#endif
