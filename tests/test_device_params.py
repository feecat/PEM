# SPDX-License-Identifier: MIT
"""Validate the common generator CLI independently of either file format."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import generate
from generate import DeviceParams


HEADER = """\
#pragma once
#ifndef MY_DEVICE_HPP
#define MY_DEVICE_HPP
#include <cstdint>
// #define PEM_PN_VENDOR_ID 666
#define PEM_VENDOR_NAME "ACME"
constexpr const char* PEM_PRODUCT_NAME = "ACME Motor";
inline constexpr char PEM_ORDER_NUMBER[] = "M-1";
#define PEM_HW_VERSION 2
constexpr auto PEM_SW_MAJOR = 3u;
#define PEM_SW_MINOR 2
#define PEM_SW_PATCH 1
/* Dummy header values:
#define PEM_OUTPUT_BYTES 7
*/
inline constexpr std::uint16_t PEM_INPUT_BYTES{256u};
# define PEM_OUTPUT_BYTES ( 64UL ) // PLC output
#define PEM_PN_VENDOR_ID 0x1234u
static constexpr auto PEM_PN_DEVICE_ID = 0x0001;
#define PEM_EIP_VENDOR_ID 1234
#define PEM_EIP_PRODUCT_CODE 41
#define PEM_EIP_MAJOR_REV 2
#define PEM_EIP_MINOR_REV 3
#define PEM_MB_PORT (500 + 2)
#define PEM_MB_UNIT_ID 1
#define PEM_BYTE_SWAP 1
#endif // MY_DEVICE_HPP
"""
CLI = ["--vid", "0x1234", "--pid", "42", "--in", "32", "--out", "16"]


class TestDeviceParams(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.header = self.root / "config with spaces.hpp"
        self.output = self.root / "generated files"
        self.hpp = ["--hpp", str(self.header)]
        self.header.write_text(HEADER, encoding="utf-8-sig")

    def invoke(self, protocol, args, output=None, expected=0):
        self.params = None
        stdout, stderr = StringIO(), StringIO()

        renderer = f"render_{protocol}"
        with redirect_stdout(stdout), redirect_stderr(stderr), \
                patch.object(generate, renderer, wraps=getattr(generate, renderer)) as render:
            try:
                result = generate.main([protocol, *args, "--output", str(output or self.output)])
            except SystemExit as exc:
                result = exc.code
            if render.called:
                self.params = render.call_args[0][0]
        self.assertEqual(result, expected, stderr.getvalue())
        self.message = stderr.getvalue()
        if expected:
            self.assertIsNone(self.params)
            self.assertFalse(stdout.getvalue())
            self.assertNotIn("Traceback", self.message)
            return
        path = Path(stdout.getvalue().strip())
        self.assertTrue(path.is_file())
        return path

    def cli(self, *args, expected=0, script=generate.__file__):
        result = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", script, *args],
            cwd=self.root, capture_output=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_no_arguments_prefer_local_header(self):
        (self.root / "pem_config.hpp").write_text(HEADER, encoding="utf-8")
        result = self.cli()
        self.assertEqual(len(result.stdout.splitlines()), 2)
        output = self.root / "generated"
        xml, = output.glob("GSDML-V2.4-ACME-Motor-*.xml")
        self.assertIn(b'VendorID="0x1234" DeviceID="0x0001"', xml.read_bytes())
        eds = (output / "ACME-Motor.eds").read_bytes()
        self.assertIn(b"VendCode = 1234;", eds)
        self.assertIn(b"ProdCode = 41;", eds)
        self.assertIn(b"MajRev = 2;", eds)
        self.assertIn(b"MinRev = 3;", eds)
        self.assertIn(b"$ Hardware 2, software 3.2.1", eds)

    def test_fallback_to_project_config(self):
        root = self.root / "pem"
        script = root / "tools" / "generate.py"
        script.parent.mkdir(parents=True)
        script.write_bytes(Path(generate.__file__).read_bytes())
        (root / "examples").mkdir()
        (root / "examples" / "pem_config.hpp").write_text(HEADER, encoding="utf-8")
        self.assertIn("ACME-Motor.eds", self.cli(script=script).stdout)
        # The installed template and an optional source-tree override share this path.
        (root / "pem_config.hpp").write_text(HEADER.replace("Motor", "Pump"), encoding="utf-8")
        implicit = self.cli("--date", "20240229", script=script)
        self.assertIn("ACME-Pump.eds", implicit.stdout)
        explicit = self.cli("--date", "20240229", "--hpp", root / "pem_config.hpp",
                            "--output", self.output)
        for a, b in zip(implicit.stdout.splitlines(), explicit.stdout.splitlines()):
            self.assertEqual((self.root / a).read_bytes(), Path(b).read_bytes())

    def test_all_overrides_and_validation_before_writes(self):
        args = ["all", *self.hpp, "--output", str(self.output), "--date", "20240229"]
        result = self.cli(*args, "--vid", "99", "--pid", "77", "--out", "22")
        self.assertEqual(result.stderr.count("overrides PEM_OUTPUT_BYTES"), 1)
        self.assertIn("overrides PEM_EIP_VENDOR_ID", result.stderr)
        self.assertIn("overrides PEM_PN_VENDOR_ID", result.stderr)
        xml, eds = (Path(p) for p in result.stdout.splitlines())
        self.assertIn(b'VendorID="0x0063" DeviceID="0x004D"', xml.read_bytes())
        self.assertIn(b"VendCode = 99;", eds.read_bytes())
        self.assertIn(b"ProdCode = 77;", eds.read_bytes())
        before = (xml.read_bytes(), eds.read_bytes())
        self.cli(*args, "--out", "502", expected=2)  # In range for GSDML only.
        self.assertEqual((xml.read_bytes(), eds.read_bytes()), before)
        self.cli("all", *self.hpp, "--output", str(xml), expected=2)
        self.assertEqual(xml.read_bytes(), before[0])

    def test_header_uses_distinct_ids_and_revisions(self):
        args = self.hpp + ["--date", "20240229"]
        xml = self.invoke("gsdml", args)
        self.assertEqual(xml, self.output / "GSDML-V2.4-ACME-Motor-20240229.xml")
        self.assertNotIn(b"\r", xml.read_bytes())
        common = dict(vendor="ACME", name="ACME Motor", order_number="M-1", hw_version=2,
                      sw_major=3, sw_minor=2, sw_patch=1, date="20240229")
        self.assertEqual(self.params, DeviceParams(0x1234, 1, 256, 64, **common))
        eds = self.invoke("eds", args)
        self.assertEqual(eds, self.output / "ACME-Motor.eds")
        self.assertIn(b"\r\n", eds.read_bytes())
        self.assertEqual(self.params, DeviceParams(1234, 41, 256, 64, major=2, minor=3, **common))

    def test_cli_only_defaults_and_explicit_file(self):
        args = ["--vid", "0X1234", "--pid", "0042", "--in", "32", "--out", "16",
                "--date", "20250131"]
        self.assertEqual(self.invoke("gsdml", args).name, "GSDML-V2.4-PEM-Device-20250131.xml")
        self.assertEqual(self.params, DeviceParams(4660, 42, 32, 16, date="20250131"))
        self.assertEqual(self.invoke("eds", args).name, "PEM-Device.eds")
        explicit = self.root / "nested dir" / "chosen.EDS"
        self.assertEqual(self.invoke("eds", CLI, output=explicit), explicit)
        self.assertRegex(self.params.date, r"^[0-9]{8}$")
        before = explicit.read_bytes()
        self.invoke("gsdml", CLI, output=explicit, expected=2)
        self.assertEqual(explicit.read_bytes(), before)

    def test_overrides_are_visible(self):
        args = self.hpp + ["--vid", "99", "--name", "Rev B", "--out", "16",
                           "--major", "127", "--minor", "255", "--order-number", "V2"]
        self.invoke("eds", args)
        for name in ("PEM_EIP_VENDOR_ID", "PEM_PRODUCT_NAME", "PEM_OUTPUT_BYTES",
                     "PEM_EIP_MAJOR_REV", "PEM_EIP_MINOR_REV", "PEM_ORDER_NUMBER"):
            self.assertIn(name, self.message)
        self.assertIn("warning", self.message)
        self.assertEqual((self.params.input_bytes, self.params.output_bytes), (256, 16))
        self.assertEqual((self.params.vid, self.params.pid), (99, 41))
        self.assertEqual((self.params.major, self.params.minor), (127, 255))
        self.assertEqual(self.params.name, "Rev B")
        self.assertEqual(self.params.order_number, "V2")

    def test_comment_markers_in_strings_and_alternative_guard(self):
        text = HEADER.replace("#ifndef MY_DEVICE_HPP", "#if !defined(MY_DEVICE_HPP)")
        text = text.replace('"ACME Motor"', r'u8"M//1 /*ok*/ \"X\""')
        self.header.write_text(text, encoding="utf-8")
        path = self.invoke("gsdml", self.hpp)
        self.assertEqual(self.params.name, 'M//1 /*ok*/ "X"')
        self.assertEqual(path.parent, self.output)

    def test_missing_values_and_unreadable_header(self):
        for i in range(0, len(CLI), 2):
            with self.subTest(flag=CLI[i]):
                self.invoke("gsdml", CLI[:i] + CLI[i + 2:], expected=2)
                self.assertIn(CLI[i], self.message)
        self.header.write_text(HEADER.replace("PEM_EIP_VENDOR_ID", "OTHER_ID"), encoding="utf-8")
        self.invoke("eds", self.hpp, expected=2)
        self.assertIn("PEM_EIP_VENDOR_ID", self.message)
        self.header.write_text("#ifndef PEM_PN_VENDOR_ID\n#define PEM_PN_VENDOR_ID 1\n#endif\n",
                               encoding="utf-8")
        self.invoke("gsdml", self.hpp + CLI, expected=2)
        self.assertIn("conditional", self.message)
        self.header.unlink()
        self.invoke("gsdml", CLI + self.hpp, expected=2)
        self.assertFalse(self.output.exists())

    def test_partial_header_and_cli_can_be_combined(self):
        self.header.write_text("#define PEM_INPUT_BYTES 8u\n#define PEM_OUTPUT_BYTES 12\n",
                               encoding="utf-8")
        self.invoke("gsdml", self.hpp + ["--vid", "9", "--pid", "10"])
        self.assertEqual(self.params, DeviceParams(9, 10, 8, 12, date=self.params.date))
        self.assertFalse(self.message)

    def test_swap_lengths(self):
        for kind, flag in (("gsdml", "--in"), ("eds", "--out")):
            self.invoke(kind, self.hpp + [flag, "31"], expected=2)
            self.assertIn("PEM_BYTE_SWAP", self.message)
        odd = HEADER.replace("256u", "31u").replace("#define PEM_BYTE_SWAP 1",
                                                    "constexpr bool PEM_BYTE_SWAP = false;")
        self.header.write_text(odd, encoding="utf-8")
        self.invoke("gsdml", self.hpp)
        self.header.write_text(odd.replace("false", "true"), encoding="utf-8")
        self.invoke("gsdml", self.hpp, expected=2)
        self.invoke("gsdml", self.hpp + ["--in", "32"])

    def test_utf8_capacity(self):
        for flag, limit in (("--name", "电" * 21), ("--order-number", "订" * 6 + "AB")):
            self.invoke("gsdml", CLI + [flag, limit])
            self.invoke("gsdml", CLI + [flag, limit + "X"], expected=2)
            self.assertIn("UTF-8 bytes", self.message)

    def test_version_limits(self):
        for hw, sw in ((0, 0), (65535, 255)):
            args = ["--hw-version", str(hw), "--sw-major", str(sw),
                    "--sw-minor", str(sw), "--sw-patch", str(sw)]
            xml = self.invoke("gsdml", self.hpp + args).read_text(encoding="utf-8")
            self.assertIn(f'HardwareRelease Value="{hw}"', xml)
            self.assertIn(f'SoftwareRelease Value="V{sw}.{sw}.{sw}"', xml)

    def test_rejects_ambiguous_or_nonliteral_definitions(self):
        for definition in (
            "#define PEM_OUTPUT_BYTES (2 * 4)",
            "#define PEM_OUTPUT_BYTES BASE_LENGTH",
            "#define PEM_OUTPUT_BYTES(x) x",
            "#define PEM_OUTPUT_BYTES 010",
            "#define PEM_OUTPUT_BYTES 4 \\\n    + 8",
            "constexpr auto PEM_OUTPUT_BYTES = sizeof(Storage);",
            "#if 0\n#define PEM_OUTPUT_BYTES 80\n#endif",
            "#ifdef FEATURE\n#define PEM_OUTPUT_BYTES 80\n#else\n#define PEM_OUTPUT_BYTES 40\n#endif",
            "#define PEM_OUTPUT_BYTES 10\n#undef PEM_OUTPUT_BYTES",
            "#define PEM_OUTPUT_BYTES 10\nconstexpr auto PEM_OUTPUT_BYTES = 10;",
            "#define PEM_OUTPUT_BYTES 0",
            "#define PEM_OUTPUT_BYTES 10\n/* unfinished",
            "#define PEM_OUTPUT_BYTES 10\n#if HEADER_OPTION",
            '#define PEM_OUTPUT_BYTES 10\n#define PEM_VENDOR_NAME "incomplete',
        ):
            with self.subTest(definition=definition):
                self.header.write_text(HEADER.replace("# define PEM_OUTPUT_BYTES ( 64UL )",
                                                      definition), encoding="utf-8")
                self.invoke("gsdml", self.hpp, expected=2)
        self.assertFalse(self.output.exists())

    def test_bounds_and_invalid_metadata_leave_file_intact(self):
        for kind, limit in (("gsdml", 1440), ("eds", 500)):
            valid = ["--vid", "1", "--pid", "65535", "--in", str(limit), "--out", "1"]
            path = self.invoke(kind, valid)
            path.write_bytes(b"original")
            for key, value in (("--vid", "0"), ("--pid", "65536"), ("--in", "0"),
                               ("--in", "3+1"), ("--in", str(limit + 1)),
                               ("--out", "0"), ("--out", str(limit + 1)), ("--out", "-1"),
                               ("--hw-version", "1.0"), ("--hw-version", "65536"),
                               ("--sw-major", "256"), ("--sw-minor", "256"), ("--sw-patch", "256"),
                               ("--vendor", "a" * 33), ("--name", " "), ("--name", "A\nB"),
                               ("--order-number", "x" * 21), ("--date", "20250229"),
                               ("--date", "2024-03-04")):
                with self.subTest(kind=kind, key=key, value=value):
                    self.invoke(kind, valid + [key, value], output=path, expected=2)
                    self.assertEqual(path.read_bytes(), b"original")

    def test_eds_text_and_revision_limits(self):
        path = self.invoke("eds", CLI)
        path.write_bytes(b"original")
        for key, value in (("--vendor", 'Acme"'), ("--vendor", "$x"), ("--order-number", "a\\b"),
                           ("--name", 'a"b'), ("--name", "x;"), ("--name", "a;b"), ("--name", "a$b"),
                           ("--name", "a\\b"), ("--name", "a\n[Device]"), ("--name", "a\tb"),
                           ("--name", "\u00e9"), ("--name", "电机"),
                           ("--major", "0"), ("--major", "128"), ("--minor", "256")):
            with self.subTest(key=key, value=value):
                self.invoke("eds", CLI + [key, value], output=path, expected=2)
                self.assertEqual(path.read_bytes(), b"original")
        self.invoke("gsdml", CLI + ["--name", "电机 & <A>"], output=self.root / "unicode.xml")
        self.assertEqual(self.params.name, "电机 & <A>")


if __name__ == "__main__":
    unittest.main()
