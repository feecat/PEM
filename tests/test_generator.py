# SPDX-License-Identifier: MIT
"""Check GSDML and EDS files produced by the public generator CLI."""

import csv
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET


GENERATOR = Path(__file__).resolve().parents[1] / "tools" / "generate.py"
PROFILE = "http://www.profibus.com/GSDML/2003/11/DeviceProfile"
LOCATION = "{http://www.w3.org/2001/XMLSchema-instance}schemaLocation"
REQUIRED = ("--vid", "0xAD", "--pid", "4660", "--in", "29", "--out", "257")


def fields(text):
    """Read the generator's subset of EDS, preserving quoted commas and absent fields."""
    records = {}
    text = re.sub(r"(?m)^[ \t]*\$.*$", "", text)
    section = None
    for statement in text.strip().split(";"):
        if not statement.strip():
            continue
        match = re.fullmatch(r"\s*(?:\[([^]]+)\]\s*)?(\w+)\s*=\s*(.+)", statement, re.S)
        if not match:
            raise ValueError(f"Bad EDS statement {statement!r}")
        heading, key, value = match.groups()
        if heading:
            if heading in records:
                raise ValueError(f"Duplicate section {heading!r}")
            section = records[heading] = {}
        if section is None or key in section:
            raise ValueError(f"Unexpected entry {key!r}")
        row = "".join(line.strip() for line in value.splitlines())
        section[key] = next(csv.reader([row], strict=True))
    return records


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def generate(self, protocol, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", GENERATOR, protocol, "--date", "20240229", *args],
            cwd=self.root, capture_output=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if not expected:
            return (self.root / result.stdout.strip()).read_bytes()

    def test_invalid_size_preserves_file(self):
        for protocol, filename, size in (("eds", "existing.eds", "501"),
                                         ("gsdml", "existing.xml", "1441")):
            with self.subTest(protocol=protocol):
                path = self.root / filename
                path.write_bytes(b"original")
                self.generate(protocol, *REQUIRED, "--out", size, "--output", filename, expected=2)
                self.assertEqual(path.read_bytes(), b"original")

    def eds(self, *args):
        raw = self.generate("eds", *args, "--output", "adapter.eds")
        self.assertTrue(raw.endswith(b";\r\n"))
        self.assertNotRegex(raw.replace(b"\r\n", b""), rb"[\r\n]")
        return fields(raw.decode("ascii"))

    def check_io(self, sections, inputs, outputs):
        assemblies = sections["Assembly"]
        self.assertEqual(set(assemblies), {"Assem100", "Assem150"})
        for instance, count in ((100, inputs), (150, outputs)):
            data = assemblies[f"Assem{instance}"]
            self.assertEqual(bytes.fromhex(data[1]), bytes([0x20, 4, 0x24, instance, 0x30, 3]))
            self.assertEqual(data[2:], [str(count), "0x0001", "", ""])
        rpi = sections["Params"]["Param1"]
        self.assertEqual(len(rpi), 21)
        self.assertEqual(rpi[4:6], ["0xC8", "4"])
        self.assertEqual(rpi[7], "us")
        self.assertEqual(rpi[9:12], ["8000", "1000000", "8000"])
        manager = sections["Connection Manager"]
        self.assertEqual(set(manager), {"Connection1"})
        conn = manager["Connection1"]
        self.assertEqual(len(conn), 15)
        self.assertEqual(int(conn[0], 16), (1 << 26) | (1 << 16) | (1 << 1))
        self.assertEqual(int(conn[1], 16), 0x66440405)
        self.assertEqual(conn[2:5], ["Param1", str(outputs), "Assem150"])
        self.assertEqual(conn[5:8], ["Param1", str(inputs), "Assem100"])
        self.assertEqual(conn[8:12], [""] * 4)  # No proxy or target configuration.
        self.assertEqual(conn[12], "Exclusive Owner")
        self.assertEqual(bytes.fromhex(conn[14]), bytes([0x20, 4, 0x2C, 150, 0x2C, 100]))

    def test_eds_identity_and_direction(self):
        args = ("--vid", "0x1234", "--pid", "97", "--in", "17", "--out", "31",
                "--major", "3", "--minor", "28", "--vendor", "Acme, Inc.",
                "--name", "Valve bank", "--order-number", "VB-31")
        records = self.eds(*args)
        self.assertEqual(records["File"]["CreateDate"], ["02-29-2024"])
        self.assertEqual(records["Device Classification"]["Class1"], ["EtherNetIP"])
        for key, value in (("VendCode", "4660"), ("ProdCode", "97"), ("ProdType", "12"),
                           ("MajRev", "3"), ("MinRev", "28"), ("VendName", "Acme, Inc."),
                           ("ProdName", "Valve bank"), ("Catalog", "VB-31")):
            self.assertEqual(records["Device"][key], [value])
        self.check_io(records, 17, 31)
        before = (self.root / "adapter.eds").read_bytes()
        self.assertEqual(before, self.generate("eds", *args, "--output", "adapter.eds"))

    def test_eds_header_and_limits(self):
        header = self.root / "device.hpp"
        header.write_text(
            "#define PEM_EIP_VENDOR_ID 0xABCDu\n"
            "#define PEM_EIP_PRODUCT_CODE 48\n"
            "#define PEM_INPUT_BYTES 1\n"
            "inline constexpr unsigned PEM_OUTPUT_BYTES = 500;\n", encoding="ascii",
        )
        records = self.eds("--hpp", str(header))
        self.assertEqual(records["Device"]["VendCode"], ["43981"])
        self.check_io(records, 1, 500)
        records = self.eds("--hpp", str(header), "--in", "500", "--out", "1")
        self.check_io(records, 500, 1)

    def test_reject_injected_header_string(self):
        header = self.root / "device.hpp"
        # After decoding the C++ string, the quote would terminate the EDS product name.
        header.write_text(r'#define PEM_PRODUCT_NAME "X\"; VendCode=9; $"', encoding="ascii")
        self.generate("eds", "--hpp", header, *REQUIRED, "--output", "adapter.eds", expected=2)
        self.assertFalse((self.root / "adapter.eds").exists())

    def one(self, element, path):
        matches = element.findall("/".join("g:" + tag for tag in path.split("/")), {"g": PROFILE})
        self.assertEqual(len(matches), 1, path)
        return matches[0]

    def test_gsdml_fixed_device(self):
        raw = self.generate("gsdml", *REQUIRED)
        self.assertEqual(raw, (self.root / "generated" / "GSDML-V2.4-PEM-Device-20240229.xml").read_bytes())
        self.assertTrue(raw.startswith(b"<?xml "))
        self.assertNotIn(b"\r", raw)
        root = ET.fromstring(raw)
        self.assertEqual(root.tag, f"{{{PROFILE}}}ISO15745Profile")
        namespace, xsd = root.attrib[LOCATION].split()
        self.assertEqual(namespace, PROFILE)
        self.assertTrue(xsd.endswith("GSDML-DeviceProfile-V2.4.xsd"))
        self.assertEqual(self.one(root, "ProfileHeader/ISO15745Reference/ProfileTechnology").text,
                         "GSDML")
        body = self.one(root, "ProfileBody")
        identity = self.one(body, "DeviceIdentity")
        self.assertEqual(identity.get("VendorID"), "0x00AD")
        self.assertEqual(identity.get("DeviceID"), "0x1234")
        app = self.one(body, "ApplicationProcess")
        dap = self.one(app, "DeviceAccessPointList/DeviceAccessPointItem")
        self.assertEqual(dap.get("PhysicalSlots"), "0..1")
        self.assertEqual(dap.get("FixedInSlots"), "0")
        self.assertEqual(int(dap.attrib["ModuleIdentNumber"], 16), 1)
        base = self.one(dap, "VirtualSubmoduleList/VirtualSubmoduleItem")
        self.assertEqual(base.get("FixedInSubslots"), "1")
        self.assertEqual(len(self.one(base, "IOData")), 0)
        pdev = self.one(dap, "SystemDefinedSubmoduleList")
        interface = self.one(pdev, "InterfaceSubmoduleItem")
        port = self.one(pdev, "PortSubmoduleItem")
        self.assertEqual(interface.get("SubslotNumber"), "32768")
        self.assertEqual(port.get("SubslotNumber"), "32769")
        self.assertEqual(self.one(port, "MAUTypeList/MAUTypeItem").get("Value"), "16")
        self.assertEqual({item.attrib["SubslotNumber"] for item in self.one(dap, "SubslotList")},
                         {"32768", "32769"})
        timing = self.one(interface, "ApplicationRelations/TimingProperties")
        minimum = int(dap.attrib["MinDeviceInterval"])
        clock = int(timing.attrib["SendClock"])
        self.assertIn(minimum, [clock * int(r) for r in timing.attrib["ReductionRatio"].split()])
        self.assertEqual(minimum * 31.25, 8000)

        ref = self.one(dap, "UseableModules/ModuleItemRef")
        module = self.one(app, "ModuleList/ModuleItem")
        self.assertEqual(ref.get("ModuleItemTarget"), module.attrib["ID"])
        self.assertEqual(ref.get("FixedInSlots"), "1")
        self.assertEqual(int(module.attrib["ModuleIdentNumber"], 16), 0x32)
        sub = self.one(module, "VirtualSubmoduleList/VirtualSubmoduleItem")
        self.assertEqual(sub.get("FixedInSubslots"), "1")
        self.assertEqual(int(sub.attrib["SubmoduleIdentNumber"], 16), 0x132)
        limits = self.one(dap, "IOConfigData")
        self.assertEqual(limits.get("MaxDataLength"), "286")
        for direction, length in (("Input", "29"), ("Output", "257")):
            item = self.one(sub, f"IOData/{direction}/DataItem")
            self.assertEqual(item.get("DataType"), "OctetString")
            self.assertEqual(item.get("Length"), length)
            self.assertEqual(limits.get(f"Max{direction}Length"), length)
        ids = [node.attrib["ID"] for node in root.iter() if "ID" in node.attrib]
        self.assertEqual(len(set(ids)), len(ids))
        language = self.one(app, "ExternalTextList/PrimaryLanguage")
        text_ids = {text.attrib["TextId"] for text in language if text.get("Value")}
        self.assertEqual(len(text_ids), len(language))
        refs = {node.attrib["TextId"] for node in root.iter()
                if "TextId" in node.attrib and node.tag != f"{{{PROFILE}}}Text"}
        self.assertEqual(refs, text_ids)

    def test_gsdml_header_overrides_and_xml_escaping(self):
        (self.root / "board.hpp").write_text(
            '#define PEM_PN_VENDOR_ID 0xABCDu\n#define PEM_PN_DEVICE_ID 7\n'
            '#define PEM_EIP_VENDOR_ID 42\n#define PEM_EIP_PRODUCT_CODE 43\n'
            '#define PEM_INPUT_BYTES 1\ninline constexpr int PEM_OUTPUT_BYTES = 13;\n'
            '#define PEM_PRODUCT_NAME "测试 <I/O>"\n', encoding="utf-8")
        args = ("--hpp", "board.hpp", "--out", "1440", "--vendor", 'A & "B"',
                "--order-number", "A<&>", "--hw-version", "258", "--sw-major", "3",
                "--sw-minor", "4", "--sw-patch", "5", "--output", "custom.xml")
        data = self.generate("gsdml", *args)
        self.assertEqual(data, self.generate("gsdml", *args))
        body = self.one(ET.fromstring(data), "ProfileBody")
        identity = self.one(body, "DeviceIdentity")
        self.assertEqual(identity.get("VendorID"), "0xABCD")
        self.assertEqual(identity.get("DeviceID"), "0x0007")
        self.assertEqual(self.one(identity, "VendorName").get("Value"), 'A & "B"')
        self.assertEqual(self.one(body, "DeviceFunction/Family").get("ProductFamily"), "测试 <I/O>")
        dap = self.one(body, "ApplicationProcess/DeviceAccessPointList/DeviceAccessPointItem")
        self.assertEqual(self.one(dap, "ModuleInfo/OrderNumber").get("Value"), "A<&>")
        self.assertEqual(self.one(dap, "ModuleInfo/HardwareRelease").get("Value"), "258")
        self.assertEqual(self.one(dap, "ModuleInfo/SoftwareRelease").get("Value"), "V3.4.5")
        limits = self.one(dap, "IOConfigData")
        self.assertEqual(limits.get("MaxInputLength"), "1")
        self.assertEqual(limits.get("MaxOutputLength"), "1440")

    @unittest.skipUnless(os.environ.get("PEM_GSDML_XSD"), "No local GSDML V2.4 XSD configured")
    def test_local_schema(self):
        # Optional validation with a developer-supplied PI schema and its local dependencies.
        from lxml import etree
        parser = etree.XMLParser(no_network=True, resolve_entities=False)
        schema = etree.XMLSchema(etree.parse(os.environ["PEM_GSDML_XSD"], parser))
        schema.assertValid(etree.fromstring(self.generate("gsdml", *REQUIRED), parser))


if __name__ == "__main__":
    unittest.main()
