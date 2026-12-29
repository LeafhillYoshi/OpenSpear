#!/usr/bin/env python3
"""Build conservative indexes correlating Ghidra SYMBOL and DEFINED_DATA records.

Outputs in an existing --output-dir:
  Global_Data_Candidates.csv   every PROGRAM/DATA/DEFINED_DATA record
  Global_Symbol_Correlation.csv every PROGRAM/SYMBOL_TABLE/SYMBOL record
  Globals_Extraction.json      complete records and provenance

A symbol/data match means exact address equality only. It does not prove that
an item is a semantic global variable. Unmatched symbols are retained.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any
from xml.parsers import expat

EXPECTED_ROOT = "PROGRAM"
TARGET_SECTIONS = {"DATA", "SYMBOL_TABLE"}
OUTPUT_NAMES = [
    "Global_Data_Candidates.csv",
    "Global_Symbol_Correlation.csv",
    "Globals_Extraction.json",
]
DATA_COLUMNS = [
    "Address", "Data Type", "Data Type Namespace", "Size",
    "Matching Symbol Count", "Matching Symbols JSON", "XML Start Line",
    "XML End Line", "Attributes JSON", "Child Metadata JSON",
    "Interpretation Note",
]
SYMBOL_COLUMNS = [
    "Address", "Name", "Namespace", "Symbol Type", "Source Type",
    "Primary", "Mangled", "Matching Defined Data Count",
    "Matching Defined Data JSON", "XML Start Line", "XML End Line",
    "Attributes JSON",
]

class ParseFailure(Exception):
    pass

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_sections(xml_bytes: bytes, targets: set[str]) -> tuple[str, dict[str, list[dict[str, Any]]]]:
    found: dict[str, list[dict[str, Any]]] = {name: [] for name in targets}
    stack: list[dict[str, Any]] = []
    active = False
    root_name = ""
    parser = expat.ParserCreate()
    parser.buffer_text = True

    def start(name: str, attrs: dict[str, str]) -> None:
        nonlocal active, root_name
        if not stack:
            if name in targets:
                active = True
                node = {"tag": name, "attributes": dict(attrs), "xml_start_line": parser.CurrentLineNumber,
                        "xml_end_line": None, "text_parts": [], "children": []}
                found[name].append(node)
                stack.append(node)
            elif name == EXPECTED_ROOT:
                root_name = name
            return
        node = {"tag": name, "attributes": dict(attrs), "xml_start_line": parser.CurrentLineNumber,
                "xml_end_line": None, "text_parts": [], "children": []}
        stack[-1]["children"].append(node)
        stack.append(node)

    def end(_name: str) -> None:
        nonlocal active
        if stack:
            stack[-1]["xml_end_line"] = parser.CurrentLineNumber
            stack.pop()
            if not stack:
                active = False

    def chars(data: str) -> None:
        if active and stack:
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
    if not root_name:
        raise ParseFailure("Expected a PROGRAM root element")
    if stack or active:
        raise ParseFailure("XML ended while a target section was still open")
    return root_name, found

def node_dict(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "tag": node["tag"],
        "attributes": dict(node["attributes"]),
        "xml_start_line": node["xml_start_line"],
        "xml_end_line": node["xml_end_line"],
        "text": "".join(node["text_parts"]).strip(),
        "children": [node_dict(c) for c in node["children"]],
    }

def normalized_address(value: str) -> str:
    # Ghidra addresses in this export are hexadecimal strings without 0x.
    raw = value.strip().lower()
    try:
        number = int(raw, 16)
        return f"{number:x}"
    except ValueError:
        return raw

def csv_text(columns: list[str], rows: list[dict[str, Any]]) -> str:
    from io import StringIO
    buffer = StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="raise")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()

def write_outputs(output_dir: Path, payloads: dict[str, str], force: bool) -> None:
    if not output_dir.is_dir():
        raise FileNotFoundError(f"Output directory does not exist: {output_dir}")
    destinations = [output_dir / name for name in payloads]
    existing = [p for p in destinations if p.exists()]
    if existing and not force:
        names = ", ".join(str(p) for p in existing)
        raise FileExistsError(f"Refusing to overwrite existing output(s): {names}. Use --force after reviewing them.")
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

def extract(source: Path, output_dir: Path, expected_sha256: str | None, force: bool) -> dict[str, Any]:
    source = source.expanduser().resolve()
    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 and digest.lower() != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {digest}")
    root_name, sections = parse_sections(raw, TARGET_SECTIONS)
    if root_name != "PROGRAM":
        raise ParseFailure(f"Unexpected root element: {root_name}")

    data_section = sections["DATA"][0] if sections["DATA"] else None
    sym_section = sections["SYMBOL_TABLE"][0] if sections["SYMBOL_TABLE"] else None
    if data_section is None:
        raise ParseFailure("PROGRAM/DATA section was not found")
    if sym_section is None:
        raise ParseFailure("PROGRAM/SYMBOL_TABLE section was not found")

    data_nodes = [n for n in data_section["children"] if n["tag"] == "DEFINED_DATA"]
    symbols = [n for n in sym_section["children"] if n["tag"] == "SYMBOL"]
    symbols_by_address: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in symbols:
        symbols_by_address[normalized_address(node["attributes"].get("ADDRESS", ""))].append(node)
    data_by_address: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in data_nodes:
        data_by_address[normalized_address(node["attributes"].get("ADDRESS", ""))].append(node)

    data_rows: list[dict[str, Any]] = []
    for node in data_nodes:
        attrs = node["attributes"]
        matches = symbols_by_address.get(normalized_address(attrs.get("ADDRESS", "")), [])
        match_data = [{
            "attributes": dict(s["attributes"]),
            "xml_start_line": s["xml_start_line"],
            "xml_end_line": s["xml_end_line"],
        } for s in matches]
        children = [node_dict(c) for c in node["children"]]
        data_rows.append({
            "Address": attrs.get("ADDRESS", ""),
            "Data Type": attrs.get("DATATYPE", ""),
            "Data Type Namespace": attrs.get("DATATYPE_NAMESPACE", ""),
            "Size": attrs.get("SIZE", ""),
            "Matching Symbol Count": len(matches),
            "Matching Symbols JSON": json.dumps(match_data, ensure_ascii=False, separators=(",", ":")),
            "XML Start Line": node["xml_start_line"],
            "XML End Line": node["xml_end_line"],
            "Attributes JSON": json.dumps(attrs, ensure_ascii=False, sort_keys=True),
            "Child Metadata JSON": json.dumps(children, ensure_ascii=False, separators=(",", ":")),
            "Interpretation Note": "Ghidra DEFINED_DATA record; symbol matches are exact-address correlations only, not proof of semantic variable identity.",
        })

    symbol_rows: list[dict[str, Any]] = []
    for node in symbols:
        attrs = node["attributes"]
        matches = data_by_address.get(normalized_address(attrs.get("ADDRESS", "")), [])
        match_data = [{
            "attributes": dict(d["attributes"]),
            "xml_start_line": d["xml_start_line"],
            "xml_end_line": d["xml_end_line"],
        } for d in matches]
        symbol_rows.append({
            "Address": attrs.get("ADDRESS", ""),
            "Name": attrs.get("NAME", ""),
            "Namespace": attrs.get("NAMESPACE", ""),
            "Symbol Type": attrs.get("TYPE", ""),
            "Source Type": attrs.get("SOURCE_TYPE", ""),
            "Primary": attrs.get("PRIMARY", ""),
            "Mangled": attrs.get("MANGLED", ""),
            "Matching Defined Data Count": len(matches),
            "Matching Defined Data JSON": json.dumps(match_data, ensure_ascii=False, separators=(",", ":")),
            "XML Start Line": node["xml_start_line"],
            "XML End Line": node["xml_end_line"],
            "Attributes JSON": json.dumps(attrs, ensure_ascii=False, sort_keys=True),
        })

    document = {
        "schema_version": 1,
        "source": {"path": str(source), "sha256": digest, "size_bytes": len(raw)},
        "method": "All DEFINED_DATA records are indexed. SYMBOL records are correlated by exact address; no semantic global-variable inference is performed. Unmatched symbols remain in the symbol index.",
        "data_records": [node_dict(n) for n in data_nodes],
        "symbol_records": [node_dict(n) for n in symbols],
        "address_correlations": {
            addr: {
                "defined_data_count": len(data_by_address.get(addr, [])),
                "symbol_count": len(symbols_by_address.get(addr, [])),
            }
            for addr in sorted(set(data_by_address) | set(symbols_by_address))
        },
    }
    payloads = {
        OUTPUT_NAMES[0]: csv_text(DATA_COLUMNS, data_rows),
        OUTPUT_NAMES[1]: csv_text(SYMBOL_COLUMNS, symbol_rows),
        OUTPUT_NAMES[2]: json.dumps(document, ensure_ascii=False, indent=2) + "\n",
    }
    # Validate the serialized CSVs and JSON before writing any destination.
    for name in OUTPUT_NAMES[:2]:
        from io import StringIO
        parsed = list(csv.DictReader(StringIO(payloads[name])))
        if len(parsed) != (len(data_rows) if name == OUTPUT_NAMES[0] else len(symbol_rows)):
            raise RuntimeError(f"Internal CSV validation failed for {name}")
    json.loads(payloads[OUTPUT_NAMES[2]])
    write_outputs(output_dir.resolve(), payloads, force)
    return {"data_records": len(data_rows), "symbol_records": len(symbol_rows), "outputs": [str(output_dir.resolve() / n) for n in OUTPUT_NAMES]}

def self_test() -> None:
    sample = b'''<?xml version="1.0"?><!DOCTYPE PROGRAM [<!ELEMENT PROGRAM (DATA,SYMBOL_TABLE)><!ELEMENT DATA (DEFINED_DATA*)><!ELEMENT DEFINED_DATA EMPTY><!ATTLIST DEFINED_DATA ADDRESS CDATA #REQUIRED DATATYPE CDATA #REQUIRED SIZE CDATA #IMPLIED><!ELEMENT SYMBOL_TABLE (SYMBOL*)><!ELEMENT SYMBOL EMPTY><!ATTLIST SYMBOL ADDRESS CDATA #REQUIRED NAME CDATA #REQUIRED TYPE CDATA #IMPLIED>]><PROGRAM><DATA><DEFINED_DATA ADDRESS="00401000" DATATYPE="dword" SIZE="0x4"/></DATA><SYMBOL_TABLE><SYMBOL ADDRESS="00401000" NAME="g_test" TYPE="global"/><SYMBOL ADDRESS="00402000" NAME="switch_case" TYPE="global"/></SYMBOL_TABLE></PROGRAM>'''
    _, sections = parse_sections(sample, TARGET_SECTIONS)
    data = sections["DATA"][0]["children"]
    symbols = sections["SYMBOL_TABLE"][0]["children"]
    assert len(data) == 1 and len(symbols) == 2
    assert normalized_address("00401000") == normalized_address("0x00401000")
    symbols_by_address = defaultdict(list)
    for sym in symbols:
        symbols_by_address[normalized_address(sym["attributes"]["ADDRESS"])].append(sym)
    assert len(symbols_by_address[normalized_address("00401000")]) == 1
    assert len(symbols_by_address[normalized_address("00402000")]) == 1

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source_xml", nargs="?", type=Path)
    ap.add_argument("--expected-sha256")
    ap.add_argument("--output-dir", type=Path, default=Path("Analysis"))
    ap.add_argument("--force", action="store_true", help="Overwrite the listed outputs after review")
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
        result = extract(args.source_xml, args.output_dir, args.expected_sha256, args.force)
        print("Global-symbol/data extraction completed and outputs validated.")
        for name, value in result.items():
            if name == "outputs":
                for path in value:
                    print(f"  {path}")
            else:
                print(f"  {name}: {value}")
        return 0
    except (OSError, ValueError, ParseFailure, RuntimeError, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
