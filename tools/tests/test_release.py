#!/usr/bin/env python3

# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

import argparse
import os
import posixpath
import re
import subprocess
import tempfile
import unittest
import sys
import platform
import utils


linux_expected_libraries = [
    "linux-vdso.so",
    "libdl.so",
    "libresolv.so",
    "librt.so",
    "libm.so",
    "libpthread.so",
    "libc.so",
]

# Dynamic loader expected for each supported Linux machine type.
linux_dynamic_loaders = {
    "x86_64": "ld-linux-x86-64.so",
    "aarch64": "ld-linux-aarch64.so",
}

# Accept both traditional and merged /usr layouts.
linux_system_library_dirs = ("/lib", "/lib64", "/usr/lib", "/usr/lib64")

windows_expected_libraries = [
    "SHLWAPI.dll",
    "RPCRT4.dll",
    "CRYPT32.dll",
    "Secur32.dll",
    "bcrypt.dll",
    "KERNEL32.dll",
    "WS2_32.dll",
    "USERENV.dll",
    "VERSION.dll",
    "USER32.dll",
    "SHELL32.dll",
    "ole32.dll",
    "OLEAUT32.dll",
    "ADVAPI32.dll",
    "ntdll.dll",
    "IPHLPAPI.DLL",
    "NETAPI32.dll",
    "WTSAPI32.dll",
    "dbghelp.dll",
    "dbgeng.dll",
    "WINTRUST.dll",
    "SETUPAPI.dll",
    "wevtapi.dll",
    "tdh.dll",
]

# Linked only by the AWS SDK, which is not built on every platform
windows_aws_libraries = [
    "ncrypt.dll",
]

# Set from --without_aws
BUILD_AWS = True


def windows_expected_libraries_for(build_aws):
    """Return a new expected-library list for a Windows build."""
    if build_aws:
        return windows_expected_libraries + windows_aws_libraries
    return list(windows_expected_libraries)


def linux_expected_libraries_for(machine):
    """Return a new expected-library list for machine, or None if unsupported."""
    loader = linux_dynamic_loaders.get(machine)
    if loader is None:
        return None
    return linux_expected_libraries + [loader]


def linux_ldd_output(binary):
    """Return the ldd output for binary, failing if it could not be inspected."""
    result = subprocess.run(
        ["ldd", binary],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    if result.returncode != 0 or not result.stdout.strip():
        raise AssertionError(
            "ldd could not inspect %s (exit code %d): %s"
            % (binary, result.returncode, result.stderr.strip() or "no output")
        )
    return result.stdout


def nonsystem_linux_libraries(ldd_output):
    """Return the ldd entries that do not resolve into a system library dir.

    Unresolved entries, such as "libfoo.so => not found", are returned too.
    """
    nonsystem = []
    for line in ldd_output.splitlines():
        entry = line.strip()
        if not entry:
            continue
        name, arrow, target = entry.partition("=>")
        if name.startswith("linux-vdso.so"):
            continue
        fields = (target if arrow else name).split()
        path = fields[0] if fields else ""
        if not path.startswith("/") or not any(
            posixpath.normpath(path).startswith(directory + "/")
            for directory in linux_system_library_dirs
        ):
            nonsystem.append(entry)
    return nonsystem


class ReleaseTests(unittest.TestCase):
    @unittest.skipUnless(utils.platform() == "win32", "Test for Windows only")
    def test_windows_hardening(self):
        output = subprocess.check_output(
            ["dumpbin", "/HEADERS", "/LOADCONFIG", BUILD_DIR + "/osquery/osqueryd.exe"]
        ).decode("utf-8")

        # Check emitted PE metadata, not runtime enforcement or instrumentation
        # of every linked object. CFG needs load-config data as well as its
        # DLL characteristic; /CETCOMPAT is intentionally not required.
        expected_properties = [
            "Dynamic base",
            "NX compatible",
            "Control Flow Guard",
            "CF instrumented",
            "FID table present",
        ]
        if "magic # (PE32+)" in output:
            expected_properties.append("High Entropy Virtual Addresses")

        for expected_property in expected_properties:
            with self.subTest(property=expected_property):
                self.assertIsNotNone(
                    re.search(
                        r"(?im)^\s*" + re.escape(expected_property) + r"\s*$", output
                    ),
                    msg="Missing Windows hardening metadata: " + expected_property,
                )

    @unittest.skipUnless(
        utils.platform() == "linux" or utils.platform() == "darwin",
        "Test for Darwin and Linux only",
    )
    def test_no_nonsystem_link(self):

        if utils.platform() == "linux":
            output = linux_ldd_output(BUILD_DIR + "/osquery/osqueryd")

            # Require all libraries to be system libraries.
            nonsystem_libraries = nonsystem_linux_libraries(output)
            if nonsystem_libraries:
                self.fail(
                    "Found libraries outside of %s:\n%s"
                    % (
                        ", ".join(linux_system_library_dirs),
                        "\n".join(nonsystem_libraries),
                    )
                )
        else:
            proc = subprocess.call(
                "otool -L %s | awk '{ if (NR > 1) print $1}' | grep -Ev '^/usr/lib|^/System/Library'"
                % (BUILD_DIR + "/osquery/osqueryd"),
                shell=True,
            )

            # Require all libraries to be system libraries.
            self.assertEqual(proc, 1)

    @unittest.skipUnless(
        utils.platform() == "linux" or utils.platform() == "win32",
        "Test for Windows and Linux only",
    )
    def test_linked_system_libraries(self):

        if utils.platform() == "linux":
            output = linux_ldd_output(BUILD_DIR + "/osquery/osqueryd")
            libraries = [
                line.split()[0] for line in output.splitlines() if line.strip()
            ]

            machine = platform.machine()
            expected_libraries = linux_expected_libraries_for(machine)
            self.assertIsNotNone(
                expected_libraries,
                msg="Unsupported Linux machine type %r, expected one of: %s"
                % (machine, ", ".join(sorted(linux_dynamic_loaders))),
            )

            for expected_library in expected_libraries:
                found_index = -1

                for i, library in enumerate(libraries):
                    if expected_library in library:
                        found_index = i

                self.assertGreaterEqual(
                    found_index,
                    0,
                    msg="Missing expected library %s" % expected_library,
                )
                libraries.pop(found_index)

            if len(libraries) > 0:
                self.fail(
                    "Found these additional unwanted libraries linked:\n%s"
                    % ("\n".join(libraries))
                )
        elif utils.platform() == "win32":
            output_bytes = subprocess.check_output(
                "dumpbin /DEPENDENTS %s"
                % (BUILD_DIR + "/osquery/osqueryd.exe"),
            )

            self.assertTrue(output_bytes)

            output = output_bytes.decode("utf-8")
            libraries = [
                line
                for line in list(filter(None, output.split(sep="\r\n")))
                if ".dll" in line.lower()
            ]

            self.assertGreaterEqual(len(libraries), 0)

            for expected_library in windows_expected_libraries_for(BUILD_AWS):
                found_index = -1

                for i, library in enumerate(libraries):
                    if expected_library.lower() in library.lower().strip():
                        found_index = i

                self.assertGreaterEqual(
                    found_index,
                    0,
                    msg="Missing expected library %s" % expected_library,
                )
                libraries.pop(found_index)

            if len(libraries) > 0:
                self.fail(
                    "Found these additional unwanted libraries linked:\n%s"
                    % ("\n".join(libraries))
                )


class ReleaseTestHelperTests(unittest.TestCase):
    def test_expected_libraries_for_supported_machines(self):
        x86_64 = linux_expected_libraries_for("x86_64")
        self.assertIn("ld-linux-x86-64.so", x86_64)
        self.assertNotIn("ld-linux-aarch64.so", x86_64)

        aarch64 = linux_expected_libraries_for("aarch64")
        self.assertIn("ld-linux-aarch64.so", aarch64)
        self.assertNotIn("ld-linux-x86-64.so", aarch64)

    def test_expected_libraries_for_unsupported_machines(self):
        # platform.processor() returns "" on some Linux systems.
        for machine in ["", "i686", "armv7l", "riscv64"]:
            with self.subTest(machine=machine):
                self.assertIsNone(linux_expected_libraries_for(machine))

    def test_windows_expected_libraries_follow_aws(self):
        original = list(windows_expected_libraries)
        self.assertIn("ncrypt.dll", windows_expected_libraries_for(True))
        self.assertNotIn("ncrypt.dll", windows_expected_libraries_for(False))
        self.assertEqual(windows_expected_libraries, original)

    def test_expected_libraries_are_not_mutated(self):
        original = list(linux_expected_libraries)
        linux_expected_libraries_for("x86_64")
        self.assertEqual(
            linux_expected_libraries_for("aarch64"),
            original + ["ld-linux-aarch64.so"],
        )
        self.assertEqual(linux_expected_libraries, original)

    def test_system_library_layouts_are_accepted(self):
        layouts = {
            "merged /usr x86_64": (
                "\tlinux-vdso.so.1 (0x00007ffd)\n"
                "\tlibdl.so.2 => /usr/lib/x86_64-linux-gnu/libdl.so.2 (0x00007f01)\n"
                "\tlibc.so.6 => /usr/lib/x86_64-linux-gnu/libc.so.6 (0x00007f02)\n"
                "\t/lib64/ld-linux-x86-64.so.2 (0x00007f03)\n"
            ),
            "traditional x86_64": (
                "\tlinux-vdso.so.1 =>  (0x00007ffd)\n"
                "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f02)\n"
                "\t/lib64/ld-linux-x86-64.so.2 (0x00007f03)\n"
            ),
            "lib64 x86_64": (
                "\tlibc.so.6 => /usr/lib64/libc.so.6 (0x00007f02)\n"
                "\t/lib64/ld-linux-x86-64.so.2 (0x00007f03)\n"
            ),
            "aarch64": (
                "\tlinux-vdso.so.1 (0x0000ffff)\n"
                "\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ff02)\n"
                "\t/lib/ld-linux-aarch64.so.1 (0x0000ff03)\n"
            ),
        }
        for layout, output in layouts.items():
            with self.subTest(layout=layout):
                self.assertEqual(nonsystem_linux_libraries(output), [])

    def test_nonsystem_libraries_are_rejected(self):
        entries = [
            "libfoo.so.1 => /usr/local/lib/libfoo.so.1 (0x00007f01)",
            "libfoo.so.1 => /opt/foo/lib/libfoo.so.1 (0x00007f01)",
            "libfoo.so.1 => /usr/lib/../local/lib/libfoo.so.1 (0x00007f01)",
            "libfoo.so.1 => /libfoo/libfoo.so.1 (0x00007f01)",
            "libfoo.so.1 => ./libfoo.so.1 (0x00007f01)",
            "libfoo.so.1 => not found",
            "/opt/foo/ld-linux-x86-64.so.2 (0x00007f03)",
            "statically linked",
        ]
        for entry in entries:
            with self.subTest(entry=entry):
                output = (
                    "\tlibc.so.6 => /usr/lib/libc.so.6 (0x00007f02)\n\t%s\n" % entry
                )
                self.assertEqual(nonsystem_linux_libraries(output), [entry])

    @unittest.skipUnless(utils.platform() == "linux", "Test for Linux only")
    def test_failed_ldd_inspection_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            missing_binary = os.path.join(directory, "osqueryd")
            with self.assertRaisesRegex(AssertionError, "ldd could not inspect"):
                linux_ldd_output(missing_binary)


if __name__ == "__main__":
    arg_parser = argparse.ArgumentParser()

    arg_parser.add_argument(
        "--build_dir",
        required=True,
        help="Path of the build directory",
    )

    arg_parser.add_argument(
        "--without_aws",
        action="store_true",
        help="osquery was built without the AWS SDK",
    )

    args, remaining = arg_parser.parse_known_args()
    BUILD_DIR = args.build_dir
    BUILD_AWS = not args.without_aws

    additional_argv = [sys.argv[0]]
    additional_argv.extend(remaining)

    unittest.main(argv=additional_argv)
