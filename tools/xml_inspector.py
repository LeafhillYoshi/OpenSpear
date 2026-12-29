#!/usr/bin/env python3
"""Read-only structural inspector for Ghidra XML program exports.

Uses Python's standard-library Expat parser. It never resolves or fetches
external entities/DTDs. The source XML is opened read-only and is never changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from xml.parsers import expat

SCRIPT_VERSION = "1.0.0"
DEFAULT_SAMPLE_LIMIT = 5
DEFAULT_PREVIEW_LENGTH = 100


def _expanded_name(raw: str) -> dict[str, str | None]:
    """Convert Expat's namespace-expanded name to an explicit structure."""
    if "}" in raw:
        uri, local = raw.split("}", 1)
        return {"expanded_name": "{" + uri + "}" + local, "namespace_uri": uri, "local_name": local}
    return {"expanded_name": raw, "namespace_uri": None, "local_name": raw}


def _bounded_preview(value: str, limit: int) -> str:
    value = value.strip()
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)] + "…"


class XMLInspector:
    def __init__(self, file_path: str | os.PathLike[str], sample_limit: int = DEFAULT_SAMPLE_LIMIT,
                 preview_length: int = DEFAULT_PREVIEW_LENGTH):
        if sample_limit < 1:
            raise ValueError("sample_limit must be at least 1")
        if preview_length < 1:
            raise ValueError("preview_length must be at least 1")
        self.file_path = Path(file_path)
        self.sample_limit = sample_limit
        self.preview_length = preview_length
        self.result: dict[str, Any] | None = None
        self.error: dict[str, Any] | None = None

    def inspect(self) -> dict[str, Any]:
        if not self.file_path.is_file():
            raise FileNotFoundError(f"XML source is not a regular file: {self.file_path}")

        raw_hash = hashlib.sha256()
        size_bytes = 0
        with self.file_path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                raw_hash.update(chunk)
                size_bytes += len(chunk)

        state: dict[str, Any] = {
            "root_element": None,
            "element_counts": Counter(),
            "parent_child_counts": Counter(),
            "attribute_stats": defaultdict(lambda: defaultdict(lambda: {
                "count": 0, "distinct_values": set(), "sample_values": []
            })),
            "pattern_counts": Counter(),
            "pattern_samples": defaultdict(list),
            "exact_counts": Counter(),
            "exact_samples": defaultdict(list),
            "text_stats": defaultdict(lambda: {
                "element_count": 0,
                "direct_elements_with_text": 0,
                "direct_whitespace_only_elements": 0,
                "direct_total_characters": 0,
                "direct_previews": [],
                "descendant_elements_with_text": 0,
                "descendant_total_characters": 0,
                "descendant_previews": [],
            }),
            "element_examples": defaultdict(list),
            "namespaces": [],
            "doctype": None,
            "xml_declaration": None,
            "stack": [],
        }

        parser = expat.ParserCreate(namespace_separator="}")
        # Keep expanded names as URI}local; prefix mappings are recorded by
        # StartNamespaceDeclHandler rather than appended to each name.
        parser.namespace_prefixes = False

        def start_namespace(prefix: str | None, uri: str) -> None:
            state["namespaces"].append({
                "prefix": prefix,
                "namespace_uri": uri,
                "line": parser.CurrentLineNumber,
            })

        def start_doctype(name: str, system_id: str | None, public_id: str | None,
                          has_internal_subset: int) -> None:
            state["doctype"] = {
                "name": name,
                "system_id": system_id,
                "public_id": public_id,
                "has_internal_subset": bool(has_internal_subset),
            }

        def xml_decl(version: str, encoding: str | None, standalone: int) -> None:
            state["xml_declaration"] = {
                "version": version,
                "encoding": encoding,
                "standalone": None if standalone == -1 else bool(standalone),
            }

        def start_element(raw_name: str, attrs: dict[str, str]) -> None:
            name_info = _expanded_name(raw_name)
            tag = name_info["expanded_name"]
            line = parser.CurrentLineNumber
            if not state["stack"]:
                state["root_element"] = tag
            else:
                state["stack"][-1]["child_tags"].append(tag)
                state["parent_child_counts"][(state["stack"][-1]["tag"], tag)] += 1

            state["element_counts"][tag] += 1
            for attr_raw, value in attrs.items():
                attr_info = _expanded_name(attr_raw)
                attr_name = attr_info["expanded_name"]
                stat = state["attribute_stats"][tag][attr_name]
                stat["count"] += 1
                stat["distinct_values"].add(value)
                if value not in stat["sample_values"] and len(stat["sample_values"]) < self.sample_limit:
                    stat["sample_values"].append(value[:240])

            if len(state["element_examples"][tag]) < self.sample_limit:
                state["element_examples"][tag].append({
                    "line": line,
                    "attributes": {k: v[:240] for k, v in list(attrs.items())[:12]},
                })

            state["stack"].append({
                "tag": tag,
                "line": line,
                "attributes": dict(attrs),
                "attribute_names": tuple(sorted(_expanded_name(k)["expanded_name"] for k in attrs)),
                "child_tags": [],
                "child_fingerprints": [],
                "direct_text_parts": [],
                "direct_length": 0,
                "descendant_length": 0,
                "descendant_preview_parts": [],
            })

        def character_data(data: str) -> None:
            if not state["stack"] or not data:
                return
            current = state["stack"][-1]
            current["direct_length"] += len(data)
            # Keep full direct text for an exact parsed-subtree fingerprint.
            # The source document is streamed, and aggregate previews stay bounded.
            current["direct_text_parts"].append(data)
            for ancestor in state["stack"][:-1]:
                ancestor["descendant_length"] += len(data)
                if sum(len(x) for x in ancestor["descendant_preview_parts"]) < self.preview_length * 2:
                    ancestor["descendant_preview_parts"].append(data[: self.preview_length * 2])

        def end_element(raw_name: str) -> None:
            frame = state["stack"].pop()
            tag = frame["tag"]
            direct_raw = "".join(frame["direct_text_parts"])
            direct_trimmed = direct_raw.strip()
            descendant_raw = "".join(frame["descendant_preview_parts"])
            descendant_trimmed = descendant_raw.strip()

            stats = state["text_stats"][tag]
            stats["element_count"] += 1
            stats["direct_total_characters"] += frame["direct_length"]
            if direct_trimmed:
                stats["direct_elements_with_text"] += 1
                preview = _bounded_preview(direct_trimmed, self.preview_length)
                if preview not in stats["direct_previews"] and len(stats["direct_previews"]) < self.sample_limit:
                    stats["direct_previews"].append(preview)
            elif frame["direct_length"]:
                stats["direct_whitespace_only_elements"] += 1

            stats["descendant_total_characters"] += frame["descendant_length"]
            if descendant_trimmed:
                stats["descendant_elements_with_text"] += 1
                preview = _bounded_preview(descendant_trimmed, self.preview_length)
                if preview not in stats["descendant_previews"] and len(stats["descendant_previews"]) < self.sample_limit:
                    stats["descendant_previews"].append(preview)

            pattern_key = (tag, frame["attribute_names"], tuple(frame["child_tags"]))
            state["pattern_counts"][pattern_key] += 1
            if len(state["pattern_samples"][pattern_key]) < self.sample_limit:
                state["pattern_samples"][pattern_key].append(frame["line"])

            # Fingerprint the complete parsed subtree (expanded tag, exact attributes,
            # exact direct text and ordered child-subtree fingerprints). This is parsed-
            # structure identity, not byte-for-byte identity of the source markup.
            exact_obj = {
                "tag": tag,
                "attributes": sorted(frame["attributes"].items()),
                "direct_text": direct_raw,
                "children": frame["child_fingerprints"],
            }
            exact_payload = json.dumps(exact_obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            exact_key = hashlib.sha256(exact_payload.encode("utf-8")).hexdigest()
            if exact_key not in state["exact_counts"]:
                state["exact_counts"][exact_key] = {"tag": tag, "count": 0, "sample_start_lines": []}
            state["exact_counts"][exact_key]["count"] += 1
            if len(state["exact_counts"][exact_key]["sample_start_lines"]) < self.sample_limit:
                state["exact_counts"][exact_key]["sample_start_lines"].append(frame["line"])
            if state["stack"]:
                state["stack"][-1]["child_fingerprints"].append(exact_key)

        parser.StartElementHandler = start_element
        parser.EndElementHandler = end_element
        parser.CharacterDataHandler = character_data
        parser.StartNamespaceDeclHandler = start_namespace
        parser.StartDoctypeDeclHandler = start_doctype
        parser.XmlDeclHandler = xml_decl
        # Explicitly skip external entities and do not parse external parameter entities.
        parser.ExternalEntityRefHandler = lambda context, base, system_id, public_id: 1
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

        try:
            with self.file_path.open("rb") as stream:
                while chunk := stream.read(64 * 1024):
                    parser.Parse(chunk, False)
                parser.Parse(b"", True)
        except expat.ExpatError as exc:
            self.error = {
                "message": str(exc),
                "line": getattr(exc, "lineno", None),
                "column": getattr(exc, "offset", None),
                "partial_results_discarded": True,
            }
            raise ValueError(
                f"Malformed XML at line {self.error['line']}, column {self.error['column']}: {exc}"
            ) from exc

        if state["stack"]:
            raise ValueError("XML parser completed with an unexpectedly non-empty element stack")

        attr_schema: list[dict[str, Any]] = []
        for tag in sorted(state["attribute_stats"]):
            for attr_name in sorted(state["attribute_stats"][tag]):
                stat = state["attribute_stats"][tag][attr_name]
                attr_schema.append({
                    "element": tag,
                    "attribute": attr_name,
                    "occurrences": stat["count"],
                    "distinct_value_count": len(stat["distinct_values"]),
                    "sample_values": stat["sample_values"],
                })

        parent_child = [
            {"parent": parent, "child": child, "count": count}
            for (parent, child), count in sorted(state["parent_child_counts"].items())
        ]
        patterns = [
            {
                "tag": key[0],
                "attribute_names": list(key[1]),
                "child_elements_in_order": list(key[2]),
                "count": count,
                "sample_start_lines": state["pattern_samples"][key],
            }
            for key, count in sorted(state["pattern_counts"].items(), key=lambda item: (-item[1], item[0][0]))
        ]
        exact_duplicates = [
            {"tag": value["tag"], "count": value["count"],
             "sample_start_lines": value["sample_start_lines"]}
            for value in state["exact_counts"].values() if value["count"] > 1
        ]
        exact_duplicates.sort(key=lambda item: (-item["count"], item["tag"]))

        text_content = {tag: stats for tag, stats in sorted(state["text_stats"].items())}
        result = {
            "tool": {"name": "xml_inspector.py", "version": SCRIPT_VERSION, "parser": "xml.parsers.expat"},
            "source": {
                "path": str(self.file_path.resolve()),
                "size_bytes": size_bytes,
                "sha256": raw_hash.hexdigest(),
                "line_count": self._count_lines(),
            },
            "document": {
                "root_element": state["root_element"],
                "xml_declaration": state["xml_declaration"],
                "doctype": state["doctype"],
                "namespace_declarations": state["namespaces"],
            },
            "parsing": {"status": "complete", "external_entity_resolution": "disabled"},
            "summary": {
                "total_elements": sum(state["element_counts"].values()),
                "unique_element_names": len(state["element_counts"]),
                "parent_child_relationship_types": len(parent_child),
                "structural_pattern_types": len(patterns),
                "exact_duplicate_groups": len(exact_duplicates),
            },
            "element_counts": dict(sorted(state["element_counts"].items())),
            "parent_child_relationships": parent_child,
            "attribute_schemas": attr_schema,
            "structural_patterns": patterns,
            "exact_duplicate_groups": exact_duplicates,
            "text_content": text_content,
            "element_examples": dict(sorted(state["element_examples"].items())),
            "warnings": [],
            "parsing_errors": [],
        }
        # Enforce actual JSON serializability and round-trip integrity.
        encoded = json.dumps(result, ensure_ascii=False, indent=2)
        decoded = json.loads(encoded)
        if decoded != result:
            raise ValueError("JSON round-trip validation failed")
        self.result = result
        return result

    def _count_lines(self) -> int:
        count = 0
        last_byte = b""
        with self.file_path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                count += chunk.count(b"\n")
                last_byte = chunk[-1:]
        if not last_byte:
            return 0
        return count if last_byte == b"\n" else count + 1


def _write_json(result: dict[str, Any], output: Path, force: bool) -> None:
    if output.exists() and not force:
        raise FileExistsError(f"Refusing to overwrite existing file: {output} (use --force to replace it)")
    if not output.parent.exists():
        raise FileNotFoundError(f"Output directory does not exist: {output.parent}")
    payload = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    # Exclusive creation prevents accidental overwrite between check and open.
    mode = "w" if force else "x"
    with output.open(mode, encoding="utf-8", newline="\n") as stream:
        stream.write(payload)


def run_self_tests() -> None:
    import tempfile

    def parse_text(xml_text: str) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.xml"
            path.write_text(xml_text, encoding="utf-8")
            return XMLInspector(path).inspect()

    # 1. Well-formed XML and root/counts.
    r = parse_text('<root><item id="1"/><item id="2"/></root>')
    assert r["document"]["root_element"] == "root"
    assert r["element_counts"]["item"] == 2

    # 2. Malformed XML is rejected; no partial analysis is returned.
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "bad.xml"
        p.write_text("<root><broken></root>", encoding="utf-8")
        try:
            XMLInspector(p).inspect()
            raise AssertionError("Malformed XML was accepted")
        except ValueError as exc:
            assert "Malformed XML" in str(exc)

    # 3. Repeated elements with different attributes are counted as one structural pattern.
    r = parse_text('<root><item id="1"/><item id="2"/></root>')
    item_patterns = [p for p in r["structural_patterns"] if p["tag"] == "item"]
    assert len(item_patterns) == 1 and item_patterns[0]["count"] == 2

    # 4. Multiple attributes are all represented.
    r = parse_text('<root><item id="1" kind="x"/></root>')
    attrs = {a["attribute"] for a in r["attribute_schemas"] if a["element"] == "item"}
    assert attrs == {"id", "kind"}

    # 5. Nested parent-child counts.
    r = parse_text("<root><parent><child/></parent></root>")
    rels = {(x["parent"], x["child"]): x["count"] for x in r["parent_child_relationships"]}
    assert rels[("root", "parent")] == 1 and rels[("parent", "child")] == 1

    # 6. Direct and descendant text are separated.
    r = parse_text("<root>outer<child>inner</child>end</root>")
    assert r["text_content"]["root"]["direct_elements_with_text"] == 1
    assert r["text_content"]["root"]["descendant_elements_with_text"] == 1
    assert r["text_content"]["child"]["direct_elements_with_text"] == 1

    # 7. Empty elements are not treated as text-bearing.
    r = parse_text("<root><empty/></root>")
    assert r["text_content"]["empty"]["direct_elements_with_text"] == 0

    # 8. Namespace URI and prefix declarations are captured.
    r = parse_text('<p:root xmlns:p="urn:test"><p:item/></p:root>')
    assert r["document"]["root_element"] == "{urn:test}root"
    assert any(n["prefix"] == "p" and n["namespace_uri"] == "urn:test" for n in r["document"]["namespace_declarations"])

    # 9. DOCTYPE metadata is captured; external entities are skipped, not fetched.
    r = parse_text('<!DOCTYPE root SYSTEM "file:///definitely-not-read.dtd" [<!ENTITY local "ok"><!ENTITY ext SYSTEM "file:///definitely-not-read.txt">]><root>&local;&ext;</root>')
    assert r["document"]["doctype"]["name"] == "root"
    assert r["document"]["doctype"]["system_id"] == "file:///definitely-not-read.dtd"

    # 10. JSON serialization/deserialization and SHA-256 provenance.
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "hash.xml"
        content = b"<root/>"
        p.write_bytes(content)
        r = XMLInspector(p).inspect()
        assert r["source"]["sha256"] == hashlib.sha256(content).hexdigest()
        assert json.loads(json.dumps(r)) == r

    print("Self-test passed: 10 test groups covering well-formed/malformed XML, attributes, patterns, nesting, text, empty tags, namespaces, DOCTYPE/external-entity safety, JSON round-trip and SHA-256.")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inspect a Ghidra XML export without modifying it or resolving external entities.")
    ap.add_argument("source", nargs="?", help="Path to source XML file")
    ap.add_argument("--output", help="Write JSON analysis to this path (parent directory must already exist)")
    ap.add_argument("--expected-sha256", help="Require this SHA-256 before parsing")
    ap.add_argument("--sample-limit", type=int, default=DEFAULT_SAMPLE_LIMIT, help="Maximum sample values/previews per field (default: 5)")
    ap.add_argument("--preview-length", type=int, default=DEFAULT_PREVIEW_LENGTH, help="Maximum text preview length (default: 100)")
    ap.add_argument("--force", action="store_true", help="Allow replacing an existing output JSON file")
    ap.add_argument("--self-test", action="store_true", help="Run built-in tests and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        run_self_tests()
        return 0
    if not args.source:
        ap.error("source XML path is required unless --self-test is used")

    inspector = XMLInspector(args.source, sample_limit=args.sample_limit, preview_length=args.preview_length)
    try:
        # Check expected hash before parsing; no analysis is performed on an unexpected file.
        expected = args.expected_sha256.lower() if args.expected_sha256 else None
        if expected:
            h = hashlib.sha256()
            with Path(args.source).open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    h.update(chunk)
            actual = h.hexdigest()
            if actual.lower() != expected:
                raise ValueError(f"SHA-256 mismatch: expected {expected}, got {actual}")
        result = inspector.inspect()
        if args.output:
            output = Path(args.output)
            _write_json(result, output, args.force)
            print(f"JSON analysis written: {output.resolve()}")
        print("XML inspection complete")
        print(f"Source: {result['source']['path']}")
        print(f"Bytes: {result['source']['size_bytes']}")
        print(f"Lines: {result['source']['line_count']}")
        print(f"SHA-256: {result['source']['sha256']}")
        print(f"Root: {result['document']['root_element']}")
        print(f"Elements: {result['summary']['total_elements']}")
        print(f"Unique element names: {result['summary']['unique_element_names']}")
        if not args.output:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, expat.ExpatError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
