#!/usr/bin/env python3
"""Extract Ghidra string-typed data and resolve bytes through MEMORY_MAP.

The XML supplies addresses, datatypes, sizes, and memory-to-file mappings. The
actual content is read from the mapped backing file (normally
ROGUESPEAR.bytes) when available. No string content is guessed from names.

Outputs in an existing --output-dir:
  Extracted_Strings.csv
  Strings_Extraction.json

By default, backing files are sought by basename beside the XML file. Use
--bytes-file to select the binary explicitly. Existing outputs are protected
unless --force is supplied.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any
from xml.parsers import expat

TARGET_SECTIONS = {"DATA", "MEMORY_MAP"}
OUTPUT_NAMES = ["Extracted_Strings.csv", "Strings_Extraction.json"]
STRING_TYPES = {"string", "terminatedcstring", "unicode"}
CSV_COLUMNS = [
    "Address", "Data Type", "Data Type Namespace", "Size", "Resolved File",
    "File Offset", "Encoding", "Decoded Text", "Raw Bytes Hex", "Read Status",
    "XML Start Line", "XML End Line", "Memory Mapping JSON", "Attributes JSON",
]

class ParseFailure(Exception):
    pass

def parse_int(value: str | None) -> int | None:
    if value is None or value.strip() == "":
        return None
    raw = value.strip().replace("_", "")
    try:
        return int(raw, 0)
    except ValueError:
        try:
            return int(raw, 16)
        except ValueError:
            return None

def parse_sections(xml_bytes: bytes, targets: set[str]) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]]]:
    found: dict[str, list[dict[str, Any]]] = {name: [] for name in targets}
    stack: list[dict[str, Any]] = []
    root_attrs: dict[str, str] = {}
    parser = expat.ParserCreate()
    parser.buffer_text = True

    def start(name: str, attrs: dict[str, str]) -> None:
        if not stack:
            if name == "PROGRAM":
                root_attrs.update(attrs)
            if name in targets:
                node = {"tag": name, "attributes": dict(attrs), "xml_start_line": parser.CurrentLineNumber,
                        "xml_end_line": None, "text_parts": [], "children": []}
                found[name].append(node)
                stack.append(node)
            return
        node = {"tag": name, "attributes": dict(attrs), "xml_start_line": parser.CurrentLineNumber,
                "xml_end_line": None, "text_parts": [], "children": []}
        stack[-1]["children"].append(node)
        stack.append(node)

    def end(_name: str) -> None:
        if stack:
            stack[-1]["xml_end_line"] = parser.CurrentLineNumber
            stack.pop()

    def chars(data: str) -> None:
        if stack:
            stack[-1]["text_parts"].append(data)

    def external_entity(*_args: Any) -> int:
        return 1

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    parser.ExternalEntityRefHandler = external_entity
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(xml_bytes, True)
    except expat.ExpatError as exc:
        raise ParseFailure(f"XML parse error at line {exc.lineno}, column {exc.offset}: {exc}") from exc
    if not root_attrs:
        raise ParseFailure("Expected a PROGRAM root element")
    if stack:
        raise ParseFailure("XML ended while a target section was still open")
    return root_attrs, found

def node_dict(node: dict[str, Any]) -> dict[str, Any]:
    return {"tag": node["tag"], "attributes": dict(node["attributes"]),
            "xml_start_line": node["xml_start_line"], "xml_end_line": node["xml_end_line"],
            "text": "".join(node["text_parts"]).strip(),
            "children": [node_dict(c) for c in node["children"]]}

def build_mappings(memory_map: dict[str, Any]) -> list[dict[str, Any]]:
    mappings: list[dict[str, Any]] = []
    for section in memory_map.get("children", []):
        if section["tag"] != "MEMORY_SECTION":
            continue
        sattrs = section["attributes"]
        section_start = parse_int(sattrs.get("START_ADDR"))
        section_length = parse_int(sattrs.get("LENGTH"))
        if section_start is None or section_length is None:
            continue
        for content in section["children"]:
            if content["tag"] != "MEMORY_CONTENTS":
                continue
            cattrs = content["attributes"]
            file_offset = parse_int(cattrs.get("FILE_OFFSET"))
            if file_offset is None:
                continue
            map_start = parse_int(cattrs.get("START_ADDR"))
            if map_start is None:
                map_start = section_start
            map_length = parse_int(cattrs.get("LENGTH"))
            if map_length is None:
                map_length = max(0, section_start + section_length - map_start)
            mappings.append({
                "section_name": sattrs.get("NAME", ""),
                "section_start": section_start,
                "section_length": section_length,
                "address_start": map_start,
                "address_end_exclusive": map_start + map_length,
                "file_name": cattrs.get("FILE_NAME", ""),
                "file_offset": file_offset,
                "file_length": map_length,
                "xml_start_line": content["xml_start_line"],
            })
    return mappings

def select_mapping(address: int | None, size: int | None, mappings: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, str]:
    if address is None or size is None:
        return None, "MISSING_ADDRESS_OR_SIZE"
    end = address + size
    candidates = [m for m in mappings if address >= m["address_start"] and end <= m["address_end_exclusive"]]
    if not candidates:
        return None, "NO_MEMORY_MAPPING"
    if len(candidates) > 1:
        return None, "AMBIGUOUS_MEMORY_MAPPING"
    return candidates[0], "MAPPED"

def decode_string(raw: bytes, datatype: str) -> tuple[str, str, str]:
    kind = datatype.casefold()
    if kind == "unicode":
        encoding = "utf-16le"
        text = raw.decode(encoding, errors="replace")
    else:
        try:
            text = raw.decode("utf-8", errors="strict")
            encoding = "utf-8"
        except UnicodeDecodeError:
            try:
                text = raw.decode("cp1252", errors="strict")
                encoding = "cp1252"
            except UnicodeDecodeError:
                text = raw.decode("latin-1", errors="replace")
                encoding = "latin-1"
    # Remove only trailing NUL terminators; preserve embedded NULs and spaces.
    text = text.rstrip("\x00")
    status = "DECODED" if "\ufffd" not in text else "DECODED_WITH_REPLACEMENT"
    return encoding, text, status

def csv_text(rows: list[dict[str, Any]]) -> str:
    from io import StringIO
    buffer = StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, extrasaction="raise")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()

def write_outputs(output_dir: Path, payloads: dict[str, str], force: bool) -> None:
    if not output_dir.is_dir():
        raise FileNotFoundError(f"Output directory does not exist: {output_dir}")
    destinations = [output_dir / name for name in payloads]
    existing = [p for p in destinations if p.exists()]
    if existing and not force:
        raise FileExistsError("Refusing to overwrite existing output(s): " + ", ".join(map(str, existing)) + ". Use --force after reviewing them.")
    staged: list[tuple[Path, Path]] = []
    try:
        for dest, content in zip(destinations, payloads.values()):
            fd, temp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=output_dir)
            temp_path = Path(temp_name)
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
            staged.append((temp_path, dest))
        for temp_path, dest in staged:
            os.replace(temp_path, dest)
    finally:
        for temp_path, _ in staged:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass

def resolve_backing_file(file_name: str, source_dir: Path, override: Path | None) -> Path | None:
    if override is not None:
        return override.expanduser().resolve()
    # Automatically resolve only a plain filename beside the XML. Never follow
    # absolute paths or directory components supplied by XML metadata.
    candidate_name = Path(file_name)
    if not file_name or candidate_name.name != file_name or candidate_name.is_absolute():
        return None
    candidate = source_dir / candidate_name
    return candidate.resolve() if candidate.is_file() else None

def extract(source: Path, output_dir: Path, expected_sha256: str | None,
            bytes_file: Path | None, include_types: set[str], force: bool) -> dict[str, Any]:
    source = source.expanduser().resolve()
    raw_xml = source.read_bytes()
    digest = hashlib.sha256(raw_xml).hexdigest()
    if expected_sha256 and digest.lower() != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {digest}")
    root_attrs, sections = parse_sections(raw_xml, TARGET_SECTIONS)
    data_section = sections["DATA"][0] if sections["DATA"] else None
    memory_map = sections["MEMORY_MAP"][0] if sections["MEMORY_MAP"] else None
    if data_section is None:
        raise ParseFailure("PROGRAM/DATA section was not found")
    if memory_map is None:
        raise ParseFailure("PROGRAM/MEMORY_MAP section was not found")
    mappings = build_mappings(memory_map)

    candidates = [n for n in data_section["children"] if n["tag"] == "DEFINED_DATA" and
                  n["attributes"].get("DATATYPE", "").casefold() in include_types]
    rows: list[dict[str, Any]] = []
    json_records: list[dict[str, Any]] = []
    for node in candidates:
        attrs = node["attributes"]
        address = parse_int(attrs.get("ADDRESS"))
        size = parse_int(attrs.get("SIZE"))
        mapping, mapping_status = select_mapping(address, size, mappings)
        actual_file: Path | None = None
        file_offset: int | None = None
        status = mapping_status
        encoding = ""
        decoded = ""
        raw_hex = ""
        if mapping is not None and address is not None and size is not None:
            file_offset = mapping["file_offset"] + (address - mapping["address_start"])
            actual_file = resolve_backing_file(mapping["file_name"], source.parent, bytes_file)
            if actual_file is None:
                status = "BACKING_FILE_NOT_FOUND"
            else:
                with actual_file.open("rb") as handle:
                    handle.seek(file_offset)
                    raw_bytes = handle.read(size)
                raw_hex = raw_bytes.hex()
                if len(raw_bytes) != size:
                    status = "SHORT_READ"
                else:
                    encoding, decoded, decode_status = decode_string(raw_bytes, attrs.get("DATATYPE", ""))
                    status = decode_status
        mapping_info = None if mapping is None else {
            "section_name": mapping["section_name"],
            "section_address_start": f"0x{mapping['address_start']:x}",
            "section_address_end_exclusive": f"0x{mapping['address_end_exclusive']:x}",
            "file_name": mapping["file_name"],
            "file_offset_for_record": None if file_offset is None else f"0x{file_offset:x}",
            "mapping_xml_start_line": mapping["xml_start_line"],
        }
        row = {
            "Address": attrs.get("ADDRESS", ""),
            "Data Type": attrs.get("DATATYPE", ""),
            "Data Type Namespace": attrs.get("DATATYPE_NAMESPACE", ""),
            "Size": attrs.get("SIZE", ""),
            "Resolved File": "" if actual_file is None else str(actual_file),
            "File Offset": "" if file_offset is None else f"0x{file_offset:x}",
            "Encoding": encoding,
            "Decoded Text": decoded,
            "Raw Bytes Hex": raw_hex,
            "Read Status": status,
            "XML Start Line": node["xml_start_line"],
            "XML End Line": node["xml_end_line"],
            "Memory Mapping JSON": json.dumps(mapping_info, ensure_ascii=False, sort_keys=True),
            "Attributes JSON": json.dumps(attrs, ensure_ascii=False, sort_keys=True),
        }
        rows.append(row)
        json_records.append({
            "tag": node["tag"], "attributes": dict(attrs),
            "xml_start_line": node["xml_start_line"], "xml_end_line": node["xml_end_line"],
            "memory_mapping": mapping_info, "read_status": status, "resolved_file": row["Resolved File"],
            "file_offset": file_offset, "encoding": encoding, "decoded_text": decoded,
            "raw_bytes_hex": raw_hex,
        })

    document = {
        "schema_version": 1,
        "source": {"path": str(source), "sha256": digest, "size_bytes": len(raw_xml),
                   "program_name": root_attrs.get("NAME", ""), "image_base": root_attrs.get("IMAGE_BASE", "")},
        "backing_file_override": None if bytes_file is None else str(bytes_file.expanduser().resolve()),
        "string_datatypes_included": sorted(include_types),
        "method": "String-like DEFINED_DATA records are selected by datatype. Address-to-file offset translation uses MEMORY_MAP/MEMORY_SECTION/MEMORY_CONTENTS. Content is read only from the mapped backing file; missing mappings or files remain explicitly unresolved.",
        "records": json_records,
    }
    payloads = {
        OUTPUT_NAMES[0]: csv_text(rows),
        OUTPUT_NAMES[1]: json.dumps(document, ensure_ascii=False, indent=2) + "\n",
    }
    from io import StringIO
    if len(list(csv.DictReader(StringIO(payloads[OUTPUT_NAMES[0]])))) != len(rows):
        raise RuntimeError("Internal CSV validation failed")
    json.loads(payloads[OUTPUT_NAMES[1]])
    write_outputs(output_dir.resolve(), payloads, force)
    return {"outputs": [str(output_dir.resolve() / n) for n in OUTPUT_NAMES]}

def self_test() -> None:
    sample = b'''<?xml version="1.0"?><!DOCTYPE PROGRAM [<!ELEMENT PROGRAM (DATA,MEMORY_MAP)><!ELEMENT DATA (DEFINED_DATA*)><!ELEMENT DEFINED_DATA EMPTY><!ATTLIST DEFINED_DATA ADDRESS CDATA #REQUIRED DATATYPE CDATA #REQUIRED SIZE CDATA #REQUIRED><!ELEMENT MEMORY_MAP (MEMORY_SECTION*)><!ELEMENT MEMORY_SECTION (MEMORY_CONTENTS*)><!ATTLIST MEMORY_SECTION NAME CDATA #REQUIRED START_ADDR CDATA #REQUIRED LENGTH CDATA #REQUIRED><!ELEMENT MEMORY_CONTENTS EMPTY><!ATTLIST MEMORY_CONTENTS FILE_NAME CDATA #REQUIRED FILE_OFFSET CDATA #REQUIRED>]><PROGRAM NAME="TEST"><DATA><DEFINED_DATA ADDRESS="00401010" DATATYPE="string" SIZE="0x6"/></DATA><MEMORY_MAP><MEMORY_SECTION NAME=".rdata" START_ADDR="00401000" LENGTH="0x100"><MEMORY_CONTENTS FILE_NAME="fixture.bin" FILE_OFFSET="0x10"/></MEMORY_SECTION></MEMORY_MAP></PROGRAM>'''
    root, sections = parse_sections(sample, TARGET_SECTIONS)
    assert root.get("NAME") == "TEST"
    mappings = build_mappings(sections["MEMORY_MAP"][0])
    mapping, status = select_mapping(int("00401010", 16), 6, mappings)
    assert status == "MAPPED" and mapping is not None
    offset = mapping["file_offset"] + (int("00401010", 16) - mapping["address_start"])
    fixture = b"\x00" * 0x20 + b"Hello\x00"
    assert fixture[offset:offset + 6] == b"Hello\x00"
    enc, text, decode_status = decode_string(b"Hello\x00", "string")
    assert enc == "utf-8" and text == "Hello" and decode_status == "DECODED"
    enc, text, _ = decode_string("Hi".encode("utf-16le") + b"\x00\x00", "unicode")
    assert enc == "utf-16le" and text == "Hi"

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source_xml", nargs="?", type=Path)
    ap.add_argument("--expected-sha256")
    ap.add_argument("--output-dir", type=Path, default=Path("Analysis"))
    ap.add_argument("--bytes-file", type=Path, help="Backing bytes file; overrides MEMORY_CONTENTS FILE_NAME lookup")
    ap.add_argument("--include-datatype", action="append", default=[], help="Additional exact datatype name to include (repeatable)")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    try:
        if args.self_test:
            self_test()
            print("Self-test passed.")
            if args.source_xml is None:
                return 0
        if args.source_xml is None:
            ap.error("source_xml is required unless --self-test is used alone")
        include_types = set(STRING_TYPES) | {x.casefold() for x in args.include_datatype}
        result = extract(args.source_xml, args.output_dir, args.expected_sha256, args.bytes_file, include_types, args.force)
        print("String extraction completed; unresolved content is marked in Read Status.")
        for path in result["outputs"]:
            print(f"  {path}")
        return 0
    except (OSError, ValueError, ParseFailure, RuntimeError, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
