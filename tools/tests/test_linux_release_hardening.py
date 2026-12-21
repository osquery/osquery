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


def inspect_elf(binary):
    """Inspect an artifact without executing it."""
    environment = dict(os.environ)
    environment["LC_ALL"] = "C"

    try:
        result = subprocess.run(
            ["readelf", "-W", "-h", "-l", "-d", str(binary)],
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
    args, remaining = parser.parse_known_args()

    BUILD_DIR = args.build_dir

    unittest.main(argv=[sys.argv[0]] + remaining)
