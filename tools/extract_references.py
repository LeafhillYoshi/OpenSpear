#!/usr/bin/env python3
"""Extract Ghidra markup references, external libraries, and relocations.

Outputs in an existing --output-dir:
  Extracted_References.csv   all records under PROGRAM/MARKUP
  External_Libraries.csv     PROGRAM/EXT_LIBRARY_TABLE entries
  Relocations.csv            PROGRAM/RELOCATION_TABLE entries
  References_Extraction.json complete records and provenance

Reference records retain original attributes and XML line numbers. No call
relationship or control-flow meaning is inferred beyond the exported fields.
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

TARGET_SECTIONS = {"MARKUP", "EXT_LIBRARY_TABLE", "RELOCATION_TABLE"}
OUTPUT_NAMES = ["Extracted_References.csv", "External_Libraries.csv", "Relocations.csv", "References_Extraction.json"]
REFERENCE_COLUMNS = [
    "Reference Type", "Address", "Target Address", "Base Address", "Operand Index",
    "User Defined", "Primary", "Stack Pointer Offset", "Frame Pointer Offset",
    "Library Program Name", "Library Label", "Library Ordinal", "Library Address",
    "Equate Name", "Equate Value", "XML Start Line", "XML End Line", "Attributes JSON", "Text",
]
LIBRARY_COLUMNS = ["Name", "Path", "XML Start Line", "XML End Line", "Attributes JSON"]
RELOCATION_COLUMNS = ["Address", "Status", "Type", "Value", "Bytes", "Symbol Name", "XML Start Line", "XML End Line", "Attributes JSON"]

class ParseFailure(Exception):
    pass

def parse_sections(xml_bytes: bytes, targets: set[str]) -> tuple[str, dict[str, list[dict[str, Any]]]]:
    found: dict[str, list[dict[str, Any]]] = {name: [] for name in targets}
    stack: list[dict[str, Any]] = []
    root_name = ""
    parser = expat.ParserCreate()
    parser.buffer_text = True

    def start(name: str, attrs: dict[str, str]) -> None:
        nonlocal root_name
        if not stack:
            if name == "PROGRAM":
                root_name = name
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
    if not root_name:
        raise ParseFailure("Expected a PROGRAM root element")
    if stack:
        raise ParseFailure("XML ended while a target section was still open")
    return root_name, found

def node_dict(node: dict[str, Any]) -> dict[str, Any]:
    return {"tag": node["tag"], "attributes": dict(node["attributes"]),
            "xml_start_line": node["xml_start_line"], "xml_end_line": node["xml_end_line"],
            "text": "".join(node["text_parts"]).strip(),
            "children": [node_dict(c) for c in node["children"]]}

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

def extract(source: Path, output_dir: Path, expected_sha256: str | None, force: bool) -> dict[str, Any]:
    source = source.expanduser().resolve()
    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 and digest.lower() != expected_sha256.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected_sha256}, got {digest}")
    root_name, sections = parse_sections(raw, TARGET_SECTIONS)
    if root_name != "PROGRAM":
        raise ParseFailure(f"Unexpected root element: {root_name}")

    markup = sections["MARKUP"][0] if sections["MARKUP"] else {"children": []}
    libraries = sections["EXT_LIBRARY_TABLE"][0] if sections["EXT_LIBRARY_TABLE"] else {"children": []}
    relocations = sections["RELOCATION_TABLE"][0] if sections["RELOCATION_TABLE"] else {"children": []}

    ref_nodes = list(markup["children"])
    ref_rows: list[dict[str, Any]] = []
    for node in ref_nodes:
        attrs = node["attributes"]
        ref_rows.append({
            "Reference Type": node["tag"],
            "Address": attrs.get("ADDRESS", ""),
            "Target Address": attrs.get("TO_ADDRESS", ""),
            "Base Address": attrs.get("BASE_ADDRESS", ""),
            "Operand Index": attrs.get("OPERAND_INDEX", ""),
            "User Defined": attrs.get("USER_DEFINED", ""),
            "Primary": attrs.get("PRIMARY", ""),
            "Stack Pointer Offset": attrs.get("STACK_PTR_OFFSET", ""),
            "Frame Pointer Offset": attrs.get("FRAME_PTR_OFFSET", ""),
            "Library Program Name": attrs.get("LIB_PROG_NAME", ""),
            "Library Label": attrs.get("LIB_LABEL", ""),
            "Library Ordinal": attrs.get("LIB_ORDINAL", ""),
            "Library Address": attrs.get("LIB_ADDR", ""),
            "Equate Name": attrs.get("NAME", ""),
            "Equate Value": attrs.get("VALUE", ""),
            "XML Start Line": node["xml_start_line"],
            "XML End Line": node["xml_end_line"],
            "Attributes JSON": json.dumps(attrs, ensure_ascii=False, sort_keys=True),
            "Text": "".join(node["text_parts"]).strip(),
        })
    library_nodes = libraries["children"]
    library_rows = [{
        "Name": n["attributes"].get("NAME", ""),
        "Path": n["attributes"].get("PATH", ""),
        "XML Start Line": n["xml_start_line"],
        "XML End Line": n["xml_end_line"],
        "Attributes JSON": json.dumps(n["attributes"], ensure_ascii=False, sort_keys=True),
    } for n in library_nodes]
    relocation_nodes = relocations["children"]
    relocation_rows = [{
        "Address": n["attributes"].get("ADDRESS", ""),
        "Status": n["attributes"].get("STATUS", ""),
        "Type": n["attributes"].get("TYPE", ""),
        "Value": n["attributes"].get("VALUE", ""),
        "Bytes": n["attributes"].get("BYTES", ""),
        "Symbol Name": n["attributes"].get("SYMBOL_NAME", ""),
        "XML Start Line": n["xml_start_line"],
        "XML End Line": n["xml_end_line"],
        "Attributes JSON": json.dumps(n["attributes"], ensure_ascii=False, sort_keys=True),
    } for n in relocation_nodes]

    document = {
        "schema_version": 1,
        "source": {"path": str(source), "sha256": digest, "size_bytes": len(raw)},
        "method": "All records beneath PROGRAM/MARKUP, PROGRAM/EXT_LIBRARY_TABLE, and PROGRAM/RELOCATION_TABLE are retained with original attributes and XML line numbers. No additional call graph or control-flow semantics are inferred.",
        "markup_references": [node_dict(n) for n in ref_nodes],
        "external_libraries": [node_dict(n) for n in library_nodes],
        "relocations": [node_dict(n) for n in relocation_nodes],
    }
    payloads = {
        OUTPUT_NAMES[0]: csv_text(REFERENCE_COLUMNS, ref_rows),
        OUTPUT_NAMES[1]: csv_text(LIBRARY_COLUMNS, library_rows),
        OUTPUT_NAMES[2]: csv_text(RELOCATION_COLUMNS, relocation_rows),
        OUTPUT_NAMES[3]: json.dumps(document, ensure_ascii=False, indent=2) + "\n",
    }
    from io import StringIO
    expected_rows = [len(ref_rows), len(library_rows), len(relocation_rows)]
    for name, count in zip(OUTPUT_NAMES[:3], expected_rows):
        if len(list(csv.DictReader(StringIO(payloads[name])))) != count:
            raise RuntimeError(f"Internal CSV validation failed for {name}")
    json.loads(payloads[OUTPUT_NAMES[3]])
    write_outputs(output_dir.resolve(), payloads, force)
    return {"outputs": [str(output_dir.resolve() / n) for n in OUTPUT_NAMES]}

def self_test() -> None:
    sample = b'''<?xml version="1.0"?><!DOCTYPE PROGRAM [<!ELEMENT PROGRAM (MARKUP,EXT_LIBRARY_TABLE,RELOCATION_TABLE)><!ELEMENT MARKUP ANY><!ELEMENT MEMORY_REFERENCE EMPTY><!ATTLIST MEMORY_REFERENCE ADDRESS CDATA #REQUIRED TO_ADDRESS CDATA #REQUIRED><!ELEMENT EXT_LIBRARY_TABLE ANY><!ELEMENT EXT_LIBRARY EMPTY><!ATTLIST EXT_LIBRARY NAME CDATA #REQUIRED><!ELEMENT RELOCATION_TABLE ANY><!ELEMENT RELOCATION EMPTY><!ATTLIST RELOCATION ADDRESS CDATA #REQUIRED TYPE CDATA #REQUIRED>]><PROGRAM><MARKUP><MEMORY_REFERENCE ADDRESS="00401000" TO_ADDRESS="00402000"/><EXT_LIBRARY_REFERENCE ADDRESS="00401010" LIB_PROG_NAME="KERNEL32.DLL" LIB_LABEL="CreateFileA"/></MARKUP><EXT_LIBRARY_TABLE><EXT_LIBRARY NAME="KERNEL32.DLL"/></EXT_LIBRARY_TABLE><RELOCATION_TABLE><RELOCATION ADDRESS="00403000" TYPE="3"/></RELOCATION_TABLE></PROGRAM>'''
    _, sections = parse_sections(sample, TARGET_SECTIONS)
    markup = sections["MARKUP"][0]["children"]
    assert len(markup) == 2 and markup[0]["tag"] == "MEMORY_REFERENCE"
    assert markup[1]["attributes"]["LIB_LABEL"] == "CreateFileA"
    assert sections["EXT_LIBRARY_TABLE"][0]["children"][0]["attributes"]["NAME"] == "KERNEL32.DLL"
    assert sections["RELOCATION_TABLE"][0]["children"][0]["attributes"]["TYPE"] == "3"

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source_xml", nargs="?", type=Path)
    ap.add_argument("--expected-sha256")
    ap.add_argument("--output-dir", type=Path, default=Path("Analysis"))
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
        result = extract(args.source_xml, args.output_dir, args.expected_sha256, args.force)
        print("Reference extraction completed and outputs validated.")
        for path in result["outputs"]:
            print(f"  {path}")
        return 0
    except (OSError, ValueError, ParseFailure, RuntimeError, FileExistsError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
