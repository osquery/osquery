#!/usr/bin/env python3

# Copyright (c) 2014-present, The osquery authors
#
# This source code is licensed as defined by the LICENSE file found in the
# root directory of this source tree.
#
# SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


def program_header(output, name):
    """Return the fields of a unique, well-formed program header."""
    rows = []

    for line in output.splitlines():
        fields = line.split()

        if fields and fields[0] == name:
            rows.append(fields)

    if len(rows) != 1:
        return None

    fields = rows[0]

    if len(fields) < 8:
        return None

    if not all(
        re.fullmatch(r"0x[0-9a-fA-F]+", value)
        for value in fields[1:6]
    ):
        return None

    if not re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", fields[-1]):
        return None

    flags = "".join(fields[6:-1])

    if not flags or not set(flags).issubset("RWE"):
        return None

    return fields


def hardening_properties(output):
    """Evaluate emitted ELF metadata, not runtime enforcement."""
    elf_types = re.findall(
        r"(?m)^[ \t]*Type:[ \t]+(\S+)(?:[ \t]|$)", output
    )
    is_dynamic = elf_types == ["DYN"]

    dynamic_flags = set()
    dynamic_flags_1 = set()
    bind_now = False

    for line in output.splitlines():
        match = re.match(
            r"^[ \t]*0x[0-9a-fA-F]+[ \t]+"
            r"\((FLAGS|FLAGS_1|BIND_NOW)\)[ \t]*(.*)$",
            line,
        )

        if match is None:
            continue

        tag, value = match.groups()

        if tag == "FLAGS":
            dynamic_flags.update(value.split())
        elif tag == "FLAGS_1":
            dynamic_flags_1.update(value.split())
        elif tag == "BIND_NOW":
            bind_now = True

    stack = program_header(output, "GNU_STACK")
    relro = program_header(output, "GNU_RELRO")

    return {
        "PIE": is_dynamic and "PIE" in dynamic_flags_1,
        "non-executable stack": (
            stack is not None
            and "E" not in "".join(stack[6:-1])
        ),
        "full RELRO": (
            relro is not None
            and int(relro[5], 16) > 0
            and (
                bind_now
                or "BIND_NOW" in dynamic_flags
                or "NOW" in dynamic_flags_1
            )
        ),
    }


# Generic fortified libc imports can originate from dependencies that
# enable _FORTIFY_SOURCE themselves. The syslog-family markers below
# are absent from the 5.24.0 Linux x86-64 artifact and present in the
# fortified 5.25.0 Linux artifacts for x86-64 and AArch64.
# In the inspected local build, C dependencies compiled with osquery's
# shared compiler flags supply these markers. They are a regression
# signal for the shared hardening configuration, not proof of first-party
# instrumentation, per-language coverage, or the effective FORTIFY level.
FORTIFY_REGRESSION_MARKERS = {
    "__syslog_chk",
    "__vsyslog_chk",
}


def dynamic_function_imports(output):
    """Return undefined function names from GNU readelf symbol output."""
    symbols = set()

    for line in output.splitlines():
        fields = line.split()

        if len(fields) < 8:
            continue

        index = fields[0]

        if not index.endswith(":") or not index[:-1].isdigit():
            continue

        if fields[3] != "FUNC" or fields[6] != "UND":
            continue

        # Ignore ELF symbol version suffixes.
        symbols.add(fields[7].split("@", 1)[0])

    return symbols


def expects_fortify(build_type):
    """Require fortified calls in standard optimized build configurations."""
    return build_type in ("Release", "RelWithDebInfo", "MinSizeRel")


def inspect_elf(binary):
    """Inspect an artifact without executing it."""
    environment = dict(os.environ)
    environment["LC_ALL"] = "C"

    try:
        result = subprocess.run(
            ["readelf", "-W", "-h", "-l", "-d", "--dyn-syms", str(binary)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            env=environment,
            timeout=30,
        )
    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            "readelf failed: " + (error.stderr or str(error)).strip()
        ) from error
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as error:
        raise RuntimeError(
            "Could not inspect Linux release artifact: " + str(error)
        ) from error

    if result.stderr.strip():
        raise RuntimeError(
            "readelf reported diagnostics: " + result.stderr.strip()
        )

    if not result.stdout.strip():
        raise RuntimeError("readelf returned no metadata")

    return result.stdout


class HardeningMetadataTests(unittest.TestCase):
    # Minimal representative GNU readelf output for parser tests.
    METADATA = (
        "  Type: DYN (Position-Independent Executable file)\n"
        "  GNU_STACK 0x0000 0x0000 0x0000 0x0000 0x0000 RW 0x10\n"
        "  GNU_RELRO 0x1000 0x1000 0x1000 0x1000 0x1000 R 0x1\n"
        "  0x000000000000001e (FLAGS) BIND_NOW\n"
        "  0x000000006ffffffb (FLAGS_1) Flags: NOW PIE\n"
    )

    def test_expected_metadata(self):
        self.assertTrue(all(hardening_properties(self.METADATA).values()))

    def test_pie_requires_both_indicators(self):
        for metadata in (
            self.METADATA.replace("Type: DYN", "Type: EXEC"),
            self.METADATA.replace("NOW PIE", "NOW"),
            self.METADATA.replace("NOW PIE", "NOW NOT_PIE"),
        ):
            with self.subTest(metadata=metadata):
                self.assertFalse(hardening_properties(metadata)["PIE"])

    def test_stack_metadata_is_required(self):
        for metadata in (
            self.METADATA.replace("GNU_STACK", "OTHER"),
            self.METADATA.replace("RW 0x10", "RWE 0x10"),
            self.METADATA.replace("RW 0x10", "invalid 0x10"),
        ):
            with self.subTest(metadata=metadata):
                self.assertFalse(
                    hardening_properties(metadata)["non-executable stack"]
                )

    def test_relro_requires_segment_and_immediate_binding(self):
        cases = (
            self.METADATA.replace("GNU_RELRO", "OTHER"),
            self.METADATA.replace("BIND_NOW", "")
            .replace("NOW PIE", "PIE"),
        )

        for metadata in cases:
            with self.subTest(metadata=metadata):
                self.assertFalse(hardening_properties(metadata)["full RELRO"])

    def test_supported_binding_indicators(self):
        cases = (
            self.METADATA.replace("BIND_NOW", ""),
            self.METADATA.replace("NOW PIE", "PIE"),
            self.METADATA.replace("(FLAGS) BIND_NOW", "(BIND_NOW)")
            .replace("NOW PIE", "PIE"),
        )

        for metadata in cases:
            with self.subTest(metadata=metadata):
                self.assertTrue(hardening_properties(metadata)["full RELRO"])

    def test_split_stack_permissions(self):
        metadata = self.METADATA.replace("RW 0x10", "R W 0x10")

        self.assertTrue(
            hardening_properties(metadata)["non-executable stack"]
        )

    def test_malformed_program_headers(self):
        stack = next(
            line
            for line in self.METADATA.splitlines()
            if "GNU_STACK" in line
        )

        cases = (
            "  GNU_STACK 0x0000 RW",
            stack.replace("0x0000", "invalid", 1),
            stack.replace("0x10", "invalid"),
        )

        for replacement in cases:
            with self.subTest(header=replacement):
                metadata = self.METADATA.replace(stack, replacement)

                self.assertFalse(
                    hardening_properties(metadata)["non-executable stack"]
                )

    def test_relro_requires_unique_nonempty_segment(self):
        relro = next(
            line
            for line in self.METADATA.splitlines()
            if "GNU_RELRO" in line
        )

        cases = (
            self.METADATA.replace(
                relro, relro.replace("0x1000", "0x0000")
            ),
            self.METADATA + relro + "\n",
        )

        for metadata in cases:
            with self.subTest(metadata=metadata):
                self.assertFalse(
                    hardening_properties(metadata)["full RELRO"]
                )

    def test_dynamic_flags_are_exact(self):
        metadata = (
            self.METADATA.replace("BIND_NOW", "NOT_BIND_NOW")
            .replace("NOW PIE", "NOT_NOW PIE")
        )

        self.assertFalse(hardening_properties(metadata)["full RELRO"])
        self.assertTrue(hardening_properties(metadata)["PIE"])

    def test_elf_type_must_be_unambiguous(self):
        for extra_type in ("DYN", "EXEC"):
            with self.subTest(elf_type=extra_type):
                metadata = (
                    self.METADATA
                    + "  Type: " + extra_type + "\n"
                )

                self.assertFalse(hardening_properties(metadata)["PIE"])

    def test_empty_metadata(self):
        self.assertFalse(any(hardening_properties("").values()))

    def test_duplicate_stack_header_is_rejected(self):
        stack = next(
            line
            for line in self.METADATA.splitlines()
            if "GNU_STACK" in line
        )

        metadata = self.METADATA + stack + "\n"

        self.assertFalse(
            hardening_properties(metadata)["non-executable stack"]
        )


    def test_dynamic_function_imports(self):
        metadata = (
            "  11: 00000000 0 FUNC GLOBAL DEFAULT UND "
            "__stack_chk_fail@GLIBC_2.4 (5)\n"
            "  12: 00000000 0 FUNC GLOBAL DEFAULT UND "
            "__memcpy_chk@GLIBC_2.3.4 (21)\n"
            "  13: 00000000 0 FUNC GLOBAL DEFAULT UND "
            "__printf_chk\n"
        )

        self.assertEqual(
            dynamic_function_imports(metadata),
            {"__stack_chk_fail", "__memcpy_chk", "__printf_chk"},
        )

    def test_nonimported_symbols_are_ignored(self):
        metadata = (
            "  11: 00000000 0 OBJECT GLOBAL DEFAULT UND "
            "__memcpy_chk\n"
            "  12: 00000001 8 FUNC GLOBAL DEFAULT 15 "
            "__stack_chk_fail\n"
            "  malformed symbol entry\n"
        )

        self.assertEqual(dynamic_function_imports(metadata), set())
        self.assertEqual(dynamic_function_imports(""), set())

    def test_stack_and_fortify_evidence_are_independent(self):
        cases = (
            ("__stack_chk_fail", True, False),
            ("__memcpy_chk", False, False),
            ("__printf_chk", False, False),
            ("__syslog_chk", False, True),
            ("__vsyslog_chk", False, True),
            ("__syslog_chk@GLIBC_2.4", False, True),
            ("__vsyslog_chk@GLIBC_2.4", False, True),
            ("__syslog_chk_extra", False, False),
            ("syslog", False, False),
            ("vsyslog", False, False),
            ("unrelated_function", False, False),
        )

        for symbol, stack, fortify in cases:
            with self.subTest(symbol=symbol):
                metadata = (
                    "  11: 00000000 0 FUNC GLOBAL DEFAULT UND "
                    + symbol
                )
                imports = dynamic_function_imports(metadata)

                self.assertEqual("__stack_chk_fail" in imports, stack)
                self.assertEqual(
                    bool(imports & FORTIFY_REGRESSION_MARKERS), fortify
                )

    def test_generic_fortify_imports_are_insufficient(self):
        # Selected imports observed in the 5.24.0 Linux x86-64
        # artifact, before osquery enabled its shared FORTIFY flag.
        # Neither generic fortified libc calls nor plain syslog calls
        # constitute the required FORTIFY regression evidence.
        symbols = (
            "__asprintf_chk",
            "__fprintf_chk",
            "__memcpy_chk",
            "__mempcpy_chk",
            "__printf_chk",
            "__snprintf_chk",
            "__sprintf_chk",
            "__vasprintf_chk",
            "syslog",
            "vsyslog",
            "__stack_chk_fail",
        )

        metadata = "\n".join(
            f"  {index}: 00000000 0 FUNC GLOBAL DEFAULT UND {symbol}"
            for index, symbol in enumerate(symbols, 1)
        )

        imports = dynamic_function_imports(metadata)

        self.assertIn("__stack_chk_fail", imports)
        self.assertFalse(imports & FORTIFY_REGRESSION_MARKERS)

    def test_fortify_markers_must_be_function_imports(self):
        metadata = (
            "  11: 00000000 0 OBJECT GLOBAL DEFAULT UND "
            "__syslog_chk\n"
            "  12: 00000001 8 FUNC GLOBAL DEFAULT 15 "
            "__vsyslog_chk\n"
        )

        imports = dynamic_function_imports(metadata)

        self.assertFalse(imports & FORTIFY_REGRESSION_MARKERS)

    def test_fortify_configuration_policy(self):
        for build_type in ("Release", "RelWithDebInfo", "MinSizeRel"):
            with self.subTest(build_type=build_type):
                self.assertTrue(expects_fortify(build_type))

        for build_type in ("Debug", "", "Unknown"):
            with self.subTest(build_type=build_type):
                self.assertFalse(expects_fortify(build_type))


@unittest.skipUnless(sys.platform.startswith("linux"), "Test for Linux only")
class LinuxReleaseHardeningTests(unittest.TestCase):
    def test_linux_hardening(self):
        binary = Path(BUILD_DIR) / "osquery" / "osqueryd"

        self.assertTrue(binary.is_file(), msg="Missing artifact: " + str(binary))

        properties = hardening_properties(inspect_elf(binary))

        for name, present in properties.items():
            with self.subTest(property=name):
                self.assertTrue(
                    present,
                    msg="Missing Linux hardening metadata: " + name,
                )

    def test_stack_protector(self):
        binary = Path(BUILD_DIR) / "osquery" / "osqueryd"

        self.assertTrue(binary.is_file(), msg="Missing artifact: " + str(binary))

        imports = dynamic_function_imports(inspect_elf(binary))

        self.assertIn(
            "__stack_chk_fail",
            imports,
            msg="Missing stack protector function evidence",
        )

    def test_fortify(self):
        if not expects_fortify(BUILD_TYPE):
            self.skipTest(
                "FORTIFY evidence is required for optimized builds only"
            )

        binary = Path(BUILD_DIR) / "osquery" / "osqueryd"

        self.assertTrue(binary.is_file(), msg="Missing artifact: " + str(binary))

        imports = dynamic_function_imports(inspect_elf(binary))

        self.assertTrue(
            imports & FORTIFY_REGRESSION_MARKERS,
            msg="Missing FORTIFY regression marker evidence "
            "(__syslog_chk or __vsyslog_chk)",
        )

    def test_inspection_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            invalid_file = Path(directory) / "invalid_elf"
            invalid_file.write_text("Not an ELF artifact", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "readelf failed:"):
                inspect_elf(invalid_file)

            missing_file = Path(directory) / "missing_elf"

            with self.assertRaisesRegex(RuntimeError, "readelf failed:"):
                inspect_elf(missing_file)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build_dir", required=True)
    parser.add_argument("--build_type", required=True)
    args, remaining = parser.parse_known_args()

    BUILD_DIR = args.build_dir
    BUILD_TYPE = args.build_type

    unittest.main(argv=[sys.argv[0]] + remaining)
