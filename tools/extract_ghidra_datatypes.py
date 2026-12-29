#!/usr/bin/env python3
"""Extract datatype definitions from a Ghidra XML program export.

The extractor records only the direct children of PROGRAM/DATATYPES and their
nested child elements. It preserves XML attributes as strings and includes
source line ranges; it does not infer layouts, resolve aliases, or normalize
numeric values.

Outputs (in an existing directory supplied with --output-dir):
  DataTypes.csv             one row per top-level datatype record
  DataType_Components.csv   one row per direct child of a datatype record
  DataTypes.json            complete structured records and provenance

The input XML is read-only. Existing outputs are never overwritten unless
--force is supplied.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any
from xml.parsers import expat

SUPPORTED_RECORD_TYPES = {
    "STRUCTURE",
    "UNION",
    "ENUM",
    "TYPE_DEF",
    "FUNCTION_DEF",
}

TYPE_COLUMNS = [
    "Record Type",
    "Name",
    "Namespace",
    "Size",
    "Data Type",
    "Data Type Namespace",
    "Variable Length",
    "Member Count",
    "Enum Entry Count",
    "Parameter Count",
    "Return Type",
    "Return Type Namespace",
    "Return Type Size",
    "XML Start Line",
    "XML End Line",
    "Attributes JSON",
    "Child Records JSON",
]

COMPONENT_COLUMNS = [
    "Parent Record Type",
    "Parent Name",
    "Parent Namespace",
    "Parent XML Start Line",
    "Component Type",
    "Component Index",
    "Component XML Start Line",
    "Component XML End Line",
    "Attributes JSON",
    "Text",
    "Nested Children JSON",
]


class ParseFailure(Exception):
    """Raised when the XML cannot be safely parsed or lacks DATATYPES."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def count_lf_lines(path: Path) -> int:
    # Matches the conventional `wc -l` count: newline characters, not logical
    # records when the final line has no newline terminator.
    count = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            count += chunk.count(b"\n")
    return count


def node_to_dict(node: dict[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe recursive representation without parser internals."""
    return {
        "tag": node["tag"],
        "attributes": dict(node["attributes"]),
        "xml_start_line": node["xml_start_line"],
        "xml_end_line": node["xml_end_line"],
        "text": "".join(node["text_parts"]).strip(),
        "children": [node_to_dict(child) for child in node["children"]],
    }


def parse_datatypes(xml_bytes: bytes) -> list[dict[str, Any]]:
    """Parse direct PROGRAM/DATATYPES records with Expat source line numbers."""
    records: list[dict[str, Any]] = []
    capture_stack: list[dict[str, Any]] = []
    datatypes_seen = False
    datatypes_closed = False
    in_datatypes = False

    parser = expat.ParserCreate()
    parser.buffer_text = True

    def start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal datatypes_seen, in_datatypes
        if not in_datatypes:
            if name == "DATATYPES":
                if datatypes_seen:
                    raise ParseFailure("More than one DATATYPES element was found")
                datatypes_seen = True
                in_datatypes = True
            return

        node = {
            "tag": name,
            "attributes": dict(attrs),
            "xml_start_line": parser.CurrentLineNumber,
            "xml_end_line": None,
            "text_parts": [],
            "children": [],
        }
        if capture_stack:
            capture_stack[-1]["children"].append(node)
        capture_stack.append(node)

    def end_element(name: str) -> None:
        nonlocal datatypes_closed, in_datatypes
        if not in_datatypes:
            return
        if capture_stack:
            node = capture_stack.pop()
            node["xml_end_line"] = parser.CurrentLineNumber
            if not capture_stack:
                records.append(node)
            return
        if name == "DATATYPES":
            datatypes_closed = True
            in_datatypes = False

    def character_data(data: str) -> None:
        if in_datatypes and capture_stack:
            capture_stack[-1]["text_parts"].append(data)

    def external_entity_ref(*_args: Any) -> int:
        # Do not resolve external entities. The source export's internal DTD is
        # parsed for document structure, but external content is not fetched.
        return 1

    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = character_data
    parser.ExternalEntityRefHandler = external_entity_ref
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    try:
        parser.Parse(xml_bytes, True)
    except ParseFailure:
        raise
    except expat.ExpatError as exc:
        raise ParseFailure(
            f"XML parse error at line {exc.lineno}, column {exc.offset}: {exc}"
        ) from exc

    if not datatypes_seen or not datatypes_closed:
        raise ParseFailure("A complete DATATYPES element was not found")

    return records


def collect_text(node: dict[str, Any]) -> str:
    """Collect text from this node and descendants in document order."""
    parts = list(node["text_parts"])
    for child in node["children"]:
        parts.append(collect_text(child))
    return "".join(parts).strip()


def make_type_row(record: dict[str, Any]) -> dict[str, Any]:
    attrs = record["attributes"]
    child_tags = Counter(child["tag"] for child in record["children"])
    return_type = next(
        (child["attributes"] for child in record["children"] if child["tag"] == "RETURN_TYPE"),
        {},
    )
    children = [node_to_dict(child) for child in record["children"]]
    return {
        "Record Type": record["tag"],
        "Name": attrs.get("NAME", ""),
        "Namespace": attrs.get("NAMESPACE", ""),
        "Size": attrs.get("SIZE", ""),
        "Data Type": attrs.get("DATATYPE", ""),
        "Data Type Namespace": attrs.get("DATATYPE_NAMESPACE", ""),
        "Variable Length": attrs.get("VARIABLE_LENGTH", ""),
        "Member Count": child_tags.get("MEMBER", 0),
        "Enum Entry Count": child_tags.get("ENUM_ENTRY", 0),
        "Parameter Count": child_tags.get("PARAMETER", 0),
        "Return Type": return_type.get("DATATYPE", ""),
        "Return Type Namespace": return_type.get("DATATYPE_NAMESPACE", ""),
        "Return Type Size": return_type.get("SIZE", ""),
        "XML Start Line": record["xml_start_line"],
        "XML End Line": record["xml_end_line"],
        "Attributes JSON": json.dumps(attrs, ensure_ascii=False, sort_keys=True),
        "Child Records JSON": json.dumps(children, ensure_ascii=False, separators=(",", ":")),
    }


def make_component_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    attrs = record["attributes"]
    result: list[dict[str, Any]] = []
    for index, child in enumerate(record["children"], start=1):
        nested = [node_to_dict(item) for item in child["children"]]
        result.append(
            {
                "Parent Record Type": record["tag"],
                "Parent Name": attrs.get("NAME", ""),
                "Parent Namespace": attrs.get("NAMESPACE", ""),
                "Parent XML Start Line": record["xml_start_line"],
                "Component Type": child["tag"],
                "Component Index": index,
                "Component XML Start Line": child["xml_start_line"],
                "Component XML End Line": child["xml_end_line"],
                "Attributes JSON": json.dumps(
                    child["attributes"], ensure_ascii=False, sort_keys=True
                ),
                "Text": collect_text(child),
                "Nested Children JSON": json.dumps(
                    nested, ensure_ascii=False, separators=(",", ":")
                ),
            }
        )
    return result


def write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="raise")
        writer.writeheader()
        writer.writerows(rows)


def extract(
    source: Path,
    output_dir: Path,
    expected_sha256: str | None,
    force: bool,
) -> dict[str, Any]:
    if not source.is_file():
        raise ParseFailure(f"Input file does not exist or is not a regular file: {source}")
    if not output_dir.is_dir():
        raise ParseFailure(
            f"Output directory does not exist: {output_dir} (the tool will not create directories)"
        )

    source = source.resolve()
    output_dir = output_dir.resolve()
    actual_hash = sha256_file(source)
    if expected_sha256 and actual_hash.lower() != expected_sha256.lower():
        raise ParseFailure(
            "SHA-256 mismatch: expected "
            f"{expected_sha256.lower()}, got {actual_hash.lower()}"
        )

    output_paths = [
        output_dir / "DataTypes.csv",
        output_dir / "DataType_Components.csv",
        output_dir / "DataTypes.json",
    ]
    for path in output_paths:
        if path.resolve() == source:
            raise ParseFailure("Refusing to overwrite the input XML")
        if path.exists() and not force:
            raise ParseFailure(
                f"Output already exists: {path}\nUse --force only when you explicitly intend to replace it."
            )

    xml_bytes = source.read_bytes()
    records = parse_datatypes(xml_bytes)

    counts = Counter(record["tag"] for record in records)
    unknown = [record["tag"] for record in records if record["tag"] not in SUPPORTED_RECORD_TYPES]
    type_rows = [make_type_row(record) for record in records]
    component_rows = [row for record in records for row in make_component_rows(record)]

    component_counts = Counter(
        child["tag"] for record in records for child in record["children"]
    )
    summary = {
        "top_level_record_count": len(records),
        "record_counts": dict(sorted(counts.items())),
        "component_record_count": len(component_rows),
        "member_count": component_counts.get("MEMBER", 0),
        "enum_entry_count": sum(
            1 for record in records for child in record["children"] if child["tag"] == "ENUM_ENTRY"
        ),
        "parameter_count": sum(
            1 for record in records for child in record["children"] if child["tag"] == "PARAMETER"
        ),
        "unknown_direct_child_record_types": unknown,
    }

    result = {
        "schema_version": 1,
        "source": {
            "path": str(source),
            "file_name": source.name,
            "size_bytes": len(xml_bytes),
            "line_count_lf": xml_bytes.count(b"\n"),
            "sha256": actual_hash,
            "expected_sha256_supplied": expected_sha256,
            "sha256_match": (actual_hash.lower() == expected_sha256.lower()) if expected_sha256 else None,
            "parser": "Python xml.parsers.expat",
            "external_entity_resolution": "disabled",
        },
        "summary": summary,
        "records": [node_to_dict(record) for record in records],
    }

    # Write temporary files first, then replace destinations. This avoids
    # leaving a half-written single file if serialization fails midway.
    temp_paths: list[Path] = []
    try:
        for final_path in output_paths:
            fd, temp_name = tempfile.mkstemp(
                prefix=f".{final_path.name}.", suffix=".tmp", dir=output_dir
            )
            os.close(fd)
            temp_paths.append(Path(temp_name))

        write_csv(temp_paths[0], TYPE_COLUMNS, type_rows)
        write_csv(temp_paths[1], COMPONENT_COLUMNS, component_rows)
        with temp_paths[2].open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(result, handle, ensure_ascii=False, indent=2)
            handle.write("\n")

        for temp_path, final_path in zip(temp_paths, output_paths):
            os.replace(temp_path, final_path)
        temp_paths.clear()
    finally:
        for temp_path in temp_paths:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass

    # Re-open CSVs with the csv module to validate logical record counts.
    with output_paths[0].open("r", encoding="utf-8", newline="") as handle:
        parsed_type_rows = list(csv.DictReader(handle))
    with output_paths[1].open("r", encoding="utf-8", newline="") as handle:
        parsed_component_rows = list(csv.DictReader(handle))
    with output_paths[2].open("r", encoding="utf-8") as handle:
        parsed_json = json.load(handle)

    if len(parsed_type_rows) != len(records):
        raise ParseFailure("Post-write validation failed: datatype CSV row count mismatch")
    if len(parsed_component_rows) != len(component_rows):
        raise ParseFailure("Post-write validation failed: component CSV row count mismatch")
    if len(parsed_json.get("records", [])) != len(records):
        raise ParseFailure("Post-write validation failed: JSON record count mismatch")

    result["outputs"] = {
        "datatype_csv": str(output_paths[0]),
        "component_csv": str(output_paths[1]),
        "json": str(output_paths[2]),
        "datatype_csv_rows_validated": len(parsed_type_rows),
        "component_csv_rows_validated": len(parsed_component_rows),
        "json_records_validated": len(parsed_json["records"]),
    }
    return result


def run_self_tests() -> None:
    sample = b'''<?xml version="1.0"?>
<!DOCTYPE PROGRAM [<!ELEMENT PROGRAM (DATATYPES)><!ELEMENT DATATYPES ANY>]>
<PROGRAM>
  <DATATYPES>
    <STRUCTURE NAME="S" NAMESPACE="/test" SIZE="0x8">
      <MEMBER OFFSET="0x0" DATATYPE="int" NAME="x" SIZE="0x4"><REGULAR_CMT>member note</REGULAR_CMT></MEMBER>
    </STRUCTURE>
    <UNION NAME="U" SIZE="0x4"><MEMBER OFFSET="0x0" DATATYPE="int" NAME="i" SIZE="0x4"/></UNION>
    <ENUM NAME="E" SIZE="0x4"><ENUM_ENTRY NAME="A" VALUE="0x1" COMMENT="first"/></ENUM>
    <TYPE_DEF NAME="T" DATATYPE="DWORD" DATATYPE_NAMESPACE="/win"/>
    <FUNCTION_DEF NAME="F"><RETURN_TYPE DATATYPE="int" SIZE="0x4"/><PARAMETER ORDINAL="0x0" DATATYPE="char" NAME="c" SIZE="0x1"/></FUNCTION_DEF>
  </DATATYPES>
</PROGRAM>
'''
    records = parse_datatypes(sample)
    assert [r["tag"] for r in records] == [
        "STRUCTURE", "UNION", "ENUM", "TYPE_DEF", "FUNCTION_DEF"
    ]
    assert records[0]["xml_start_line"] == 5
    assert records[0]["children"][0]["attributes"]["NAME"] == "x"
    assert collect_text(records[0]["children"][0]) == "member note"
    assert records[2]["children"][0]["attributes"]["VALUE"] == "0x1"
    assert records[4]["children"][0]["attributes"]["DATATYPE"] == "int"

    # Ensure nodes outside DATATYPES are not captured.
    wrapped = b"<PROGRAM><OTHER><STRUCTURE NAME='outside'/></OTHER><DATATYPES><ENUM NAME='inside'/></DATATYPES></PROGRAM>"
    assert [r["attributes"]["NAME"] for r in parse_datatypes(wrapped)] == ["inside"]

    # External entities must not be expanded or fetched.
    external = b'''<!DOCTYPE PROGRAM [<!ENTITY ext SYSTEM "file:///etc/passwd">]>
<PROGRAM><DATATYPES><TYPE_DEF NAME="X" DATATYPE="int"><REGULAR_CMT>&ext;</REGULAR_CMT></TYPE_DEF></DATATYPES></PROGRAM>'''
    external_records = parse_datatypes(external)
    assert collect_text(external_records[0]["children"][0]) == ""

    print("Self-test passed: all five datatype kinds, children, comments, line tracking, scope and external-entity handling.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract Ghidra XML DATATYPES records to CSV and JSON."
    )
    parser.add_argument("source", nargs="?", help="Path to Ghidra XML export")
    parser.add_argument(
        "--output-dir",
        help="Existing output directory (use Analysis/ from the project root)",
    )
    parser.add_argument("--expected-sha256", help="Refuse input unless its SHA-256 matches")
    parser.add_argument(
        "--force", action="store_true", help="Allow replacing the three output files"
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in tests and exit")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.self_test:
        run_self_tests()
        return 0
    if not args.source or not args.output_dir:
        build_parser().error("source and --output-dir are required unless --self-test is used")

    try:
        result = extract(
            Path(args.source),
            Path(args.output_dir),
            args.expected_sha256,
            args.force,
        )
    except (OSError, ParseFailure, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(f"Source: {result['source']['path']}")
    print(f"SHA-256: {result['source']['sha256']}")
    print(f"DATATYPES records: {result['summary']['top_level_record_count']}")
    for tag, count in result["summary"]["record_counts"].items():
        print(f"  {tag}: {count}")
    print(f"Component records: {result['summary']['component_record_count']}")
    print(f"  MEMBER: {result['summary']['member_count']}")
    print(f"  ENUM_ENTRY: {result['summary']['enum_entry_count']}")
    print(f"  PARAMETER: {result['summary']['parameter_count']}")
    print("Validated outputs:")
    for key, value in result["outputs"].items():
        print(f"  {key}: {value}")
    if result["summary"]["unknown_direct_child_record_types"]:
        print("WARNING: Unknown direct DATATYPES child records were preserved:")
        for tag in result["summary"]["unknown_direct_child_record_types"]:
            print(f"  {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
