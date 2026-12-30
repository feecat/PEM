#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate PEM device descriptions with the Python 3.8+ standard library."""
import argparse
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
import re
import sys
from xml.etree import ElementTree as ET


@dataclass(frozen=True)
class DeviceParams:
    vid: int
    pid: int
    input_bytes: int
    output_bytes: int
    vendor: str = "PEM"
    name: str = "PEM Device"
    order_number: str = "PEM-001"
    hw_version: int = 1
    sw_major: int = 1
    sw_minor: int = 0
    sw_patch: int = 0
    major: int = 1
    minor: int = 0
    date: str = field(default_factory=lambda: date.today().strftime("%Y%m%d"))


# Each protocol has its own identity. Never substitute a different protocol's IDs.
COMMON = {
    "PEM_VENDOR_NAME": "vendor",
    "PEM_PRODUCT_NAME": "name",
    "PEM_ORDER_NUMBER": "order_number",
    "PEM_HW_VERSION": "hw_version",
    "PEM_SW_MAJOR": "sw_major",
    "PEM_SW_MINOR": "sw_minor",
    "PEM_SW_PATCH": "sw_patch",
    "PEM_INPUT_BYTES": "input_bytes",
    "PEM_OUTPUT_BYTES": "output_bytes",
}
PROFILES = {
    "gsdml": {"PEM_PN_VENDOR_ID": "vid", "PEM_PN_DEVICE_ID": "pid"},
    "eds": {
        "PEM_EIP_VENDOR_ID": "vid",
        "PEM_EIP_PRODUCT_CODE": "pid",
        "PEM_EIP_MAJOR_REV": "major",
        "PEM_EIP_MINOR_REV": "minor",
    },
}
REQUIRED = ("vid", "pid", "input_bytes", "output_bytes")
NUMERIC = {*REQUIRED, "hw_version", "sw_major", "sw_minor", "sw_patch", "major", "minor"}
FLAGS = {"input_bytes": "--in", "output_bytes": "--out"}


def _flag(key):
    return FLAGS.get(key, "--" + key.replace("_", "-"))


def _number(value, cpp=False):
    # Leading zeroes in decimal C++ literals would change their base.
    pattern = r"(0[xX][0-9a-fA-F]+|[0-9]+)"
    if cpp:
        pattern += r"(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?"
    match = re.fullmatch(pattern, value)
    if not match:
        raise ValueError("expected a decimal or 0x hexadecimal integer literal")
    digits = match[1]
    if digits.lower().startswith("0x"):
        return int(digits, 16)
    if cpp and len(digits) > 1 and digits.startswith("0"):
        raise ValueError("octal C++ literals are unsupported")
    return int(digits)


def _literal(value, key):
    value = value.strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    if key == "byte_swap" and value in ("true", "false"):
        return value == "true"
    if key in NUMERIC or key == "byte_swap":
        return _number(value, cpp=True)
    match = re.fullmatch(r'(?:u8)?"((?:[^"\\]|\\["\\])*)"', value)
    if not match:
        raise ValueError("expected a double-quoted string literal")
    return re.sub(r'\\(["\\])', r'\1', match[1])


# Protect quoted text while removing comments. Preserve original line numbers.
_TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|/\*|R"|"(?:[^"\\\n]|\\.)*"|"')


def _lines(path, names):
    text = path.read_text(encoding="utf-8-sig")
    continuation = re.search(r"\\[ \t]*\n", text)
    if continuation:
        line = text.count("\n", 0, continuation.start()) + 1
        raise ValueError(f"{path}:{line}: multiline macros are unsupported")

    def strip(match):
        token = match[0]
        if token in ('"', 'R"', '/*'):
            line = text.count("\n", 0, match.start()) + 1
            raise ValueError(f"{path}:{line}: raw string or unterminated literal/comment")
        if token.startswith("/"):
            return " " + "\n" * token.count("\n")
        return token

    lines = [(n, line.strip()) for n, line in enumerate(_TOKEN.sub(strip, text).split("\n"), 1)
             if line.strip() and not re.fullmatch(r"\s*#\s*pragma\s+once\s*", line)]
    # Permit the conventional outer header guard only. Nested branches remain conditional.
    if len(lines) >= 3 and re.fullmatch(r"#\s*endif", lines[-1][1]):
        guard = re.fullmatch(r"#\s*ifndef\s+(\w+)", lines[0][1])
        guard = guard or re.fullmatch(r"#\s*if\s*!\s*defined\s*\(\s*(\w+)\s*\)", lines[0][1])
        if (guard and guard[1] not in names
                and re.fullmatch(r"#\s*define\s+" + guard[1] + r"(?:\s+1)?", lines[1][1])):
            return lines[2:-1]
    return lines


def _declaration(line):
    define = re.fullmatch(r"#\s*define\s+(PEM_\w+)\b(.*)", line)
    if define:
        # No space before '(' denotes a function-like macro.
        return define[1], define[2] if define[2].startswith((" ", "\t")) else ""
    const = re.fullmatch(
        r"(?:(?:static|inline)\s+)*constexpr\s+[\w:\s*]+?[\s*](PEM_\w+)\b"
        r"\s*(?:\[\s*\])?\s*(.*)", line)
    if not const:
        return None, None
    value = const[2]
    if not value.endswith(";"):
        return const[1], ""
    value = value[:-1].strip()
    if value.startswith("="):
        value = value[1:].strip()
    elif not value.startswith("{"):
        return const[1], ""
    if value.startswith("{") and value.endswith("}"):
        value = value[1:-1]
    return const[1], value


def _header(path, names):
    values = {}
    depth = 0
    for line_no, line in _lines(path, names):
        where = f"{path}:{line_no}"
        directive = re.match(r"#\s*(if|ifdef|ifndef|else|elif|endif)\b", line)
        if directive:
            if directive[1].startswith("if"):
                depth += 1
            elif not depth:
                raise ValueError(f"{where}: unmatched #{directive[1]}")
            elif directive[1] == "endif":
                depth -= 1
            continue
        undef = re.match(r"#\s*undef\s+(\w+)", line)
        if undef and undef[1] in names:
            raise ValueError(f"{where}: cannot undefine {undef[1]}")
        name, value = _declaration(line)
        if name not in names:
            continue
        key = names[name]
        if depth:
            raise ValueError(f"{where}: conditional definition of {name} is unsupported")
        if name in values:
            raise ValueError(f"{where}: duplicate definition of {name}")
        try:
            values[name] = _literal(value, key)
        except ValueError as exc:
            raise ValueError(f"{where}: {name}: {exc}") from exc
    if depth:
        raise ValueError(f"{path}: missing #endif")
    return values


def _validate(protocol, p):
    limit = 1440 if protocol == "gsdml" else 500
    for key, low, high in (("vid", 1, 65535), ("pid", 1, 65535),
                           ("input_bytes", 1, limit), ("output_bytes", 1, limit),
                           ("hw_version", 0, 65535), ("sw_major", 0, 255),
                           ("sw_minor", 0, 255), ("sw_patch", 0, 255),
                           ("major", 1, 127), ("minor", 0, 255)):
        if not low <= getattr(p, key) <= high:
            raise ValueError(f"{_flag(key)} must be in {low}..{high}")
    for key, size, capacity in (("vendor", 32, None), ("name", 32, 63), ("order_number", 20, 20)):
        value = getattr(p, key)
        if not value.strip() or not value.isprintable() or len(value) > size:
            raise ValueError(f"{_flag(key)} needs 1..{size} printable characters")
        if capacity and len(value.encode("utf-8")) > capacity:
            raise ValueError(f"{_flag(key)} exceeds {capacity} UTF-8 bytes")
        if protocol == "eds" and (not value.isascii() or re.search(r'[";$\\]', value)):
            raise ValueError(f'{_flag(key)} needs printable ASCII excluding ", ;, $ and \\')
    if not re.fullmatch(r"[0-9]{8}", p.date):
        raise ValueError("--date must be YYYYMMDD")
    try:
        datetime.strptime(p.date, "%Y%m%d")
    except ValueError as exc:
        raise ValueError("--date must be a valid calendar date YYYYMMDD") from exc


def _values(args, formats):
    """Read one header snapshot and apply CLI overrides to the selected macros."""
    names = COMMON.copy()
    for protocol in formats:
        names.update(PROFILES[protocol])
    values = _header(args.hpp, {**names, "PEM_BYTE_SWAP": "byte_swap"}) if args.hpp else {}
    for name, key in names.items():
        raw = getattr(args, key)
        if raw is None:
            if key in REQUIRED and name not in values:
                raise ValueError(f"missing {_flag(key)} or {name} in --hpp")
            continue
        try:
            value = _number(raw) if key in NUMERIC else raw
        except ValueError as exc:
            raise ValueError(f"{_flag(key)}: {exc}") from exc
        if name in values and values[name] != value:
            print(f"warning: {_flag(key)} overrides {name} from {args.hpp}", file=sys.stderr)
        values[name] = value
    if values.get("PEM_BYTE_SWAP") and (values["PEM_INPUT_BYTES"] | values["PEM_OUTPUT_BYTES"]) & 1:
        raise ValueError("PEM_BYTE_SWAP requires even input and output sizes")
    return values


def _destination(protocol, path, p):
    suffix = ".xml" if protocol == "gsdml" else ".eds"
    if not path.is_dir() and path.suffix.lower() in (".xml", ".eds"):
        if path.suffix.lower() != suffix:
            raise ValueError(f"--output needs a directory or a {suffix} file")
        return path
    vendor, product = (re.sub(r"[^\w]+", "-", text).strip("-") for text in (p.vendor, p.name))
    if (product + "-").casefold().startswith((vendor + "-").casefold()):
        stem = product
    else:
        stem = (vendor + "-" + product).strip("-")
    if not stem:
        stem = f"PEM-{p.vid}-{p.pid}"
    if protocol == "gsdml":
        stem = f"GSDML-V2.4-{stem}-{p.date}"
    return path / (stem + suffix)


# PROFINET GSDML

PROFILE = "http://www.profibus.com/GSDML/2003/11/DeviceProfile"
SCHEMA = r".\xsd\GSDML-DeviceProfile-V2.4.xsd"
child = ET.SubElement


def _profile():
    root = ET.Element("ISO15745Profile", {
        "xmlns": PROFILE,
        "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "xsi:schemaLocation": f"{PROFILE} {SCHEMA}",
    })
    header = child(root, "ProfileHeader")
    child(header, "ProfileIdentification").text = "PROFINET Device Profile"
    child(header, "ProfileRevision").text = "1.00"
    child(header, "ProfileName").text = "Device Profile for PROFINET Devices"
    child(header, "ProfileSource").text = "PROFIBUS Nutzerorganisation e. V. (PNO)"
    child(header, "ProfileClassID").text = "Device"
    ref = child(header, "ISO15745Reference")
    child(ref, "ISO15745Part").text = "4"
    child(ref, "ISO15745Edition").text = "1"
    child(ref, "ProfileTechnology").text = "GSDML"
    return root


def _info(parent, name, description):
    info = child(parent, "ModuleInfo")
    child(info, "Name", TextId=name)
    child(info, "InfoText", TextId=description)
    return info


def _access_point(app, p):
    # 256 ticks at 31.25 us match the default 8 ms cycle of ProfinetConfig.
    dap = child(child(app, "DeviceAccessPointList"), "DeviceAccessPointItem",
                ID="DAP", ModuleIdentNumber="0x00000001", PhysicalSlots="0..1",
                FixedInSlots="0", ObjectUUID_LocalIndex="1", MinDeviceInterval="256",
                DNS_CompatibleName=f"pem-{p.vid:04x}-{p.pid:04x}", PNIO_Version="V2.4",
                RequiredSchemaVersion="V2.4", DeviceAccessSupported="false",
                SharedDeviceSupported="false", AddressAssignment="DCP")
    info = _info(dap, "T_DEVICE", "T_DESCRIPTION")
    child(info, "VendorName", Value=p.vendor)
    child(info, "OrderNumber", Value=p.order_number)
    child(info, "HardwareRelease", Value=str(p.hw_version))
    child(info, "SoftwareRelease", Value=f"V{p.sw_major}.{p.sw_minor}.{p.sw_patch}")
    # These are design targets. The application must qualify the actual device.
    child(dap, "CertificationInfo", ConformanceClass="A", NetloadClass="I")
    slots = child(dap, "SubslotList")
    child(slots, "SubslotItem", SubslotNumber="32768", TextId="T_INTERFACE")
    child(slots, "SubslotItem", SubslotNumber="32769", TextId="T_PORT")
    child(dap, "IOConfigData", MaxInputLength=str(p.input_bytes),
          MaxOutputLength=str(p.output_bytes), MaxDataLength=str(p.input_bytes + p.output_bytes))
    child(child(dap, "UseableModules"), "ModuleItemRef", ModuleItemTarget="M_IO",
          AllowedInSlots="1", FixedInSlots="1")
    base = child(child(dap, "VirtualSubmoduleList"), "VirtualSubmoduleItem",
                 ID="SM_DAP", SubmoduleIdentNumber="0x00000001", FixedInSubslots="1",
                 MayIssueProcessAlarm="false")
    child(base, "IOData")
    _info(base, "T_DEVICE", "T_DESCRIPTION")

    pdev = child(dap, "SystemDefinedSubmoduleList")
    interface = child(pdev, "InterfaceSubmoduleItem", ID="SM_INTERFACE", TextId="T_INTERFACE",
                      SubslotNumber="32768", SubmoduleIdentNumber="0x00000002",
                      SupportedRT_Classes="RT_CLASS_1")
    relations = child(interface, "ApplicationRelations", NumberOfAR="1", StartupMode="Legacy")
    # The DAP minimum interval limits the usable send clock / ratio combinations.
    child(relations, "TimingProperties", SendClock="32", ReductionRatio="1 2 4 8 16 32 64 128 256 512")
    port = child(pdev, "PortSubmoduleItem", ID="SM_PORT", TextId="T_PORT", SubslotNumber="32769",
                 SubmoduleIdentNumber="0x00000003", MAUType="100BASETXFD")
    child(child(port, "MAUTypeList"), "MAUTypeItem", Value="16", AdjustSupported="false")


def _io_module(app, p):
    module = child(child(app, "ModuleList"), "ModuleItem", ID="M_IO", ModuleIdentNumber="0x00000032")
    _info(module, "T_IO", "T_LAYOUT")
    sub = child(child(module, "VirtualSubmoduleList"), "VirtualSubmoduleItem",
                ID="SM_IO", SubmoduleIdentNumber="0x00000132", FixedInSubslots="1",
                MayIssueProcessAlarm="false")
    data = child(sub, "IOData")
    # Directions are relative to the PLC. IOPS and IOCS are protocol overhead.
    for direction, size in (("Input", p.input_bytes), ("Output", p.output_bytes)):
        block = child(data, direction, Consistency="All items consistency")
        child(block, "DataItem", DataType="OctetString", Length=str(size),
              TextId="T_" + direction.upper())
    _info(sub, "T_IO", "T_LAYOUT")


def _indent(node, margin=""):
    """Indent element-only containers on Python 3.8 as well as newer versions."""
    if len(node):
        node.text = "\n" + margin + "  "
        for part in node:
            _indent(part, margin + "  ")
            part.tail = node.text
        node[-1].tail = "\n" + margin


def render_gsdml(p: DeviceParams) -> str:
    root = _profile()
    body = child(root, "ProfileBody")
    identity = child(body, "DeviceIdentity", VendorID=f"0x{p.vid:04X}", DeviceID=f"0x{p.pid:04X}")
    child(identity, "InfoText", TextId="T_DESCRIPTION")
    child(identity, "VendorName", Value=p.vendor)
    child(child(body, "DeviceFunction"), "Family", MainFamily="I/O", ProductFamily=p.name)
    app = child(body, "ApplicationProcess")
    _access_point(app, p)
    _io_module(app, p)
    catalog = child(child(app, "ExternalTextList"), "PrimaryLanguage")
    texts = {
        "T_DEVICE": p.name,
        "T_DESCRIPTION": f"{p.name} with one Ethernet port and fixed process data",
        "T_INTERFACE": "PROFINET interface",
        "T_PORT": "Port 1",
        "T_IO": "Process data",
        "T_LAYOUT": f"{p.input_bytes} input bytes and {p.output_bytes} output bytes",
        "T_INPUT": "PLC inputs",
        "T_OUTPUT": "PLC outputs",
    }
    for key, value in texts.items():
        child(catalog, "Text", TextId=key, Value=value)
    _indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8") + "\n"


# EtherNet/IP EDS

# EDS ConnectionN bit sets. The two directions support scheduled or high priority.
CYCLIC_CLASS_1_OWNER = 0x04010002
FIXED_UNICAST_RUN_IDLE_TO_MODELESS = 0x66440405


def render_eds(p: DeviceParams) -> str:
    """Render validated parameters. Input and output are named from the PLC's perspective."""
    date = f"{p.date[4:6]}-{p.date[6:]}-{p.date[:4]}"
    # The assembly sizes are application bytes. The originator accounts for the
    # Class 1 sequence count and O->T Run/Idle header when opening the connection.
    # The assembly descriptor exposes each unstructured byte array for value editing.
    return f"""[File]
    DescText = "{p.name} EtherNet/IP adapter";
    CreateDate = {date};
    CreateTime = 00:00:00;
    ModDate = {date};
    ModTime = 00:00:00;
    Revision = 1.0;

[Device]
    VendCode = {p.vid};
    VendName = "{p.vendor}";
    ProdType = 12;
    ProdTypeStr = "Communications Adapter";
    ProdCode = {p.pid};
    MajRev = {p.major};
    MinRev = {p.minor};
    ProdName = "{p.name}";
    Catalog = "{p.order_number}";
    $ Hardware {p.hw_version}, software {p.sw_major}.{p.sw_minor}.{p.sw_patch}

[Device Classification]
    Class1 = EtherNetIP;

[Params]
    Param1 =
        0,,,0x0000,0xC8,4,
        "Requested packet interval","us","Minimum interval is 8 ms",
        8000,1000000,8000,
        ,,,,
        ,,,,
        ;

[Assembly]
    Assem100 = "PLC inputs","20 04 24 64 30 03",{p.input_bytes},0x0001,,;
    Assem150 = "PLC outputs","20 04 24 96 30 03",{p.output_bytes},0x0001,,;

[Connection Manager]
    Connection1 =
        0x{CYCLIC_CLASS_1_OWNER:08X},
        0x{FIXED_UNICAST_RUN_IDLE_TO_MODELESS:08X},
        Param1,{p.output_bytes},Assem150,
        Param1,{p.input_bytes},Assem100,
        ,,
        ,,
        "Exclusive Owner",
        "Cyclic I/O with a Run/Idle header on PLC outputs",
        "20 04 2C 96 2C 64";
"""


# Command line

def _arguments(argv):
    parser = argparse.ArgumentParser(
        description="Generate a fixed-slot GSDML V2.4 file and/or an EtherNet/IP EDS. "
                    "Use --hpp for explicit header overrides or supply --vid, --pid, "
                    "--in and --out together for independent CLI input. "
                    "When generating both formats, explicit IDs apply to both.",
        allow_abbrev=False,
    )
    parser.add_argument("format", nargs="?", choices=("all", "gsdml", "eds"), default="all",
                        help="output format (default both)")
    parser.add_argument("--hpp", type=Path,
                        help="UTF-8 #define or constexpr header (default pem_config.hpp "
                             "in the working directory, PEM root or examples/)")
    parser.add_argument("--vid", help="vendor ID, 1..65535 (decimal or 0x hex)")
    parser.add_argument("--pid", help="device ID or product code, 1..65535 (decimal or 0x hex)")
    for key, label in (("input_bytes", "input"), ("output_bytes", "output")):
        parser.add_argument(_flag(key), dest=key, metavar="BYTES",
                            help=f"PLC {label} bytes (1..1440 for GSDML, 1..500 for EDS)")
    parser.add_argument("--vendor", help="vendor name (default PEM)")
    parser.add_argument("--name", help="product name (default PEM Device)")
    parser.add_argument("--order-number", help="order number (default PEM-001)")
    parser.add_argument("--hw-version", help="hardware revision 0..65535 (default 1)")
    for part, default in (("major", 1), ("minor", 0), ("patch", 0)):
        parser.add_argument(f"--sw-{part}", help=f"software {part} 0..255 (default {default})")
    parser.add_argument("--major", help="EDS major revision 1..127 (default 1)")
    parser.add_argument("--minor", help="EDS minor revision 0..255 (default 0)")
    parser.add_argument("--date", metavar="YYYYMMDD", default=date.today().strftime("%Y%m%d"),
                        help="generation date (default today)")
    parser.add_argument("--output", type=Path, default=Path("generated"),
                        help="directory (default generated/) or a filename for one format")
    args = parser.parse_args(argv)
    if args.format == "gsdml" and (args.major is not None or args.minor is not None):
        parser.error("--major and --minor apply only to EDS")
    # Never silently fill in missing CLI IDs or lengths from a sample header.
    if args.hpp is None and all(getattr(args, key) is None for key in REQUIRED):
        args.hpp = Path("pem_config.hpp")
        if not args.hpp.exists():
            root = Path(__file__).resolve().parents[1]
            args.hpp = root / "pem_config.hpp"
            if not args.hpp.exists():
                args.hpp = root / "examples" / "pem_config.hpp"
    return parser, args


def main(argv=None):
    parser, args = _arguments(argv)
    formats = PROFILES if args.format == "all" else (args.format,)
    try:
        if (args.format == "all" and not args.output.is_dir()
                and args.output.suffix.lower() in (".xml", ".eds")):
            raise ValueError("--output must be a directory when generating both formats")
        values = _values(args, formats)
        # Validate both profiles before replacing either file.
        files = []
        for protocol in formats:
            names = {**COMMON, **PROFILES[protocol]}
            fields = {key: values[name] for name, key in names.items() if name in values}
            params = DeviceParams(**fields, date=args.date)
            _validate(protocol, params)
            path = _destination(protocol, args.output, params)
            if path.is_dir():
                raise ValueError(f"output file is a directory: {path}")
            if args.hpp and path.exists() and path.samefile(args.hpp):
                raise ValueError("--output must not overwrite --hpp")
            if protocol == "gsdml":
                data = render_gsdml(params).encode("utf-8")
            else:
                data = render_eds(params).replace("\n", "\r\n").encode("ascii")
            files.append((path, data))
        for path, data in files:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            print(path)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
