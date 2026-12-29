# OpenSpear Reference Index

This document is the navigation and provenance catalogue for the reference material in `Analysis/`. It was created in T-004 Phase 2 from direct inspection of the existing files and the authoritative Ghidra exports. It is an index and evidence map, not a game-logic analysis or a function reconstruction.

## Status vocabulary used in this index

- **Authoritative source export** — an original file in `GhidraExport/`. These files were not modified.
- **Validated extraction output** — a file whose syntax, record count, source SHA-256, and/or correspondence to another extracted representation was checked. Validation concerns the extraction, not the truth or game semantics of the underlying Ghidra export.
- **Candidate reference material** — exploratory, provisional, placeholder, or explicitly non-semantic material. Candidate records must not be treated as verified game variables, calls, or relationships.
- **Phase 2 output** — files created specifically by this phase.

## Address and lookup conventions

| Source | Address format observed | Lookup note |
|---|---|---|
| `Function_Index.csv` — `Function Address` | `0x` + 8 lowercase hex digits | Canonical function key; examples: `0x004055b0`, `0x0042e913`. |
| `Function_Index.csv` — `XML Entry Point` | 8 lowercase hex digits, no `0x` | Preserve the original XML string when comparing with XML records. |
| `Function_Address_Ranges.csv` — `Function Address` | `0x` + 8 lowercase hex digits | Join to `Function_Index.csv` on `Function Address`. |
| `Function_Address_Ranges.csv` — `Range Start`, `Range End` | 8 lowercase hex digits, no `0x` | Inclusive bounds as exported. Convert with `int(value, 16)` for range containment checks. |
| `Global_Data_Candidates.csv`, `Global_Symbol_Correlation.csv`, `Extracted_Strings.csv`, `Extracted_References.csv`, `Relocations.csv` — address columns | 8 lowercase hex digits, no `0x` | Normalize `0x` prefixes before comparison with canonical function addresses. |
| `Extracted_References.csv` — `Library Address` | 8 lowercase hex digits, no `0x` | An external-library reference address; it is not a virtual address in the main program function ranges. |
| XML source locations | decimal line numbers in `GhidraExport/ROGUESPEAR.xml` | The line of the element start tag as reported by Expat. |
| C source locations | decimal line numbers in `GhidraExport/ROGUESPEAR.c` | One-based physical line numbers. |

Canonical program addresses in this index are written as `0x` plus eight lowercase hexadecimal digits. Other extracted files preserve the formatting of their source exports; normalize before joining.

---

## A. Project reference overview

### Authoritative source exports (outside `Analysis/`, unchanged)

| File | SHA-256 | Purpose |
|---|---|---|
| `GhidraExport/ROGUESPEAR.xml` | `c60cc84f84168cb8f2ec7185139a423232a37a839140add5250a87694828acde` | Authoritative structured Ghidra export used by all XML-derived analysis datasets. |
| `GhidraExport/ROGUESPEAR.c` | `ea67a01d857e21fcb9ff45e08f91d1a597e28d3f46c726b221f24fd448049040` | Authoritative decompiler C export used by the C function candidate index and canonical function index. |
| `GhidraExport/ROGUESPEAR.bytes` | `416349dab3db5ec4e78fcd3f2bfc3926810fa2dd935a0bde4b25e4b85b29520f` | Backing program bytes used to resolve and decode extracted string records. |

`GhidraExport/ROGUESPEAR.txt` and `GhidraExport/ROGUESPEAR.gzf` also exist in the export directory, but no dataset catalogued below was generated from them during the inspected analyses. They are not primary lookup sources for this index.

### Information categories and where to find them

| Information category | Primary files in `Analysis/` | What it answers |
|---|---|---|
| Canonical function identity and provenance | `Function_Index.csv`, `Function_Index_Reconciliation.md` | Which functions exist in the union of the C and XML exports; their addresses, names, C line ranges, XML lines, match status, and XML metadata counts. |
| Function address ranges | `Function_Address_Ranges.csv` | Which inclusive address intervals belong to each XML `FUNCTION` record, and where each range occurs in the XML. |
| Original C extraction candidate | `Function_Index_candidate.csv` | Which 354 functions were extracted from `ROGUESPEAR.c`, with signatures, line ranges, and parse status. |
| Ghidra datatypes | `DataTypes.csv`, `DataTypes.json` | Which 126 top-level `STRUCTURE`, `UNION`, `TYPE_DEF`, `FUNCTION_DEF`, and `ENUM` records were exported, with sizes, counts, line ranges, and child JSON. |
| Datatype components | `DataType_Components.csv` | Which 300 member, enum-entry, parameter, return-type, and comment components belong to those datatypes. |
| Global data candidates | `Global_Data_Candidates.csv` | Which 3,811 `DEFINED_DATA` records exist at exact addresses, with data type, size, XML line, and exact-address symbol matches. |
| Global symbol correlations | `Global_Symbol_Correlation.csv` | Which 518 global `SYMBOL` records exist, including multiple symbols sharing an address and exact-address data matches. |
| Global extraction JSON | `Globals_Extraction.json` | Source metadata, raw record arrays, and the address-correlation summary for global data and symbols. |
| Extracted strings | `Extracted_Strings.csv`, `Strings_Extraction.json` | Which 371 string-like `DEFINED_DATA` records were decoded from the mapped backing bytes, with address, encoding, file offset, text, raw bytes, and read status. |
| Extracted references | `Extracted_References.csv` | Which 391 `EXT_LIBRARY_REFERENCE` records were exported from `PROGRAM/MARKUP`, with source instruction address, library program/label/address, and XML line. |
| External libraries | `External_Libraries.csv` | Which four external library table entries exist in the XML. |
| Relocations | `Relocations.csv` | Which 2,304 `RELOCATION` records exist, with address, type, empty value/symbol fields, and XML line. |
| Combined reference extraction JSON | `References_Extraction.json` | The source metadata and raw JSON arrays for the reference, library, and relocation extractions. |
| XML inspection metadata | `XML_Inspection.json` | Aggregate element counts, parent-child relationships, attribute schemas, structural patterns, duplicate groups, and parser status for the XML. |
| Function relationships | `Function_Relationships.csv` | The 391 external-library reference records with source function resolved from address ranges where possible; unresolved source records are preserved. |
| Analysis record standard | `Function_Analysis_Record_Template.md`, `Function_Analysis_Record.schema.json` | Blank human-readable format and machine-readable JSON Schema for future per-function investigations. |
| Older candidate placeholders | `Globals.csv`, `Strings.csv` | Small illustrative placeholder tables, not authoritative extraction outputs. |
| Auxiliary inventory | `Analysis/Inventory/` | Earlier GameData file inventory and preliminary T-002 reports; not canonical function evidence. |

The canonical function lookup reference is `Function_Index.csv`. Start at `Function_Address_Ranges.csv` for range membership, then use category-specific datasets only according to the evidence distinctions in section C.

---

## B. Dataset catalogue

Validation notes below reflect checks performed while creating this index: direct CSV read-back with `csv`/`DictReader`, Python `json` parsing, SHA-256 checks, and source-record field checks. None of these checks proves game semantics or a call relationship.

### B1. Function datasets

#### `Analysis/Function_Index.csv`

- **Category / verification status:** Validated extraction output; primary canonical function lookup reference. Read back with Python `csv`; 374 data rows, one header row (375 logical CSV records including header), exact required 18-column header, no row-width mismatches. Addresses unique and sorted ascending. Source hashes matched. Existing SHA-256: `9dcd4229b1317888b221ea252523551bc388ab13efee3d4f415e68a3c77665d6`.
- **Purpose:** Union index of all functions found in either the C candidate index or the XML `FUNCTION` table, preserving unmatched and library records.
- **Source export:** `GhidraExport/ROGUESPEAR.c` (via `Analysis/Function_Index_candidate.csv` and cross-check against `tools/extract_ghidra_functions.py --list-all`) and `GhidraExport/ROGUESPEAR.xml` `FUNCTION` records.
- **Logical record count:** 374 data records; 354 `matched`, 20 `xml-only`, 0 `c-only`. Library classification: 358 `n`, 16 `y`. All 354 matched records are non-library (`n`); the 20 XML-only records comprise 4 `n` and 16 `y`.
- **Important columns (exact header):** `Function Address`, `Function Symbol`, `XML Name`, `XML Entry Point`, `C Signature`, `C Start Line`, `C End Line`, `C Body Start Line`, `C Body End Line`, `XML Source Line`, `Library Function`, `Match Status`, `Address Range Count`, `Has Return Type`, `Has Typeinfo Comment`, `Has Stack Frame`, `Stack Variable Count`, `Register Variable Count`.
- **Primary lookup keys:** `Function Address` (374/374 unique); `XML Name` and `XML Entry Point` are also unique among XML-derived records. `Function Symbol` is populated only for the 354 matched records and is unique among populated values.
- **Cross-reference keys:** `Function Address` joins to `Function_Address_Ranges.csv` (same formatted key). `XML Entry Point` links to XML `FUNCTION ENTRY_POINT` strings. `XML Source Line` points to the `FUNCTION` start tag in `ROGUESPEAR.xml`. `C Start Line`/`C End Line` and body lines point to `ROGUESPEAR.c`. C-only fields are empty on XML-only rows.
- **Important derived facts verified from this file:** `RETURN_TYPE` present on 240 rows, `TYPEINFO_CMT` on 372, `STACK_FRAME` on 374; `REGISTER_VAR` count 15 elements across 8 functions; `STACK_VAR` count 1,246 elements across 343 functions; 10,508 address ranges in total.
- **Known limitations:** Boolean yes/no fields collapse the XML comment presence into presence/absence only; the full XML `TYPEINFO_CMT` text is not carried in this CSV. Stack/register variable names and types are not listed here, only counts. Twenty XML-only functions have empty C fields.

#### `Analysis/Function_Address_Ranges.csv`

- **Category / verification status:** Validated extraction output and canonical range lookup. Read back with Python `csv`; 10,508 data rows plus header, exact 7-column header, sequential 1-based range indices per function, exact match against an independent Expat parse of direct-child `ADDRESS_RANGE` elements of `FUNCTION`. Existing SHA-256: `020986670167b00dfc8daf99894fcff8849a168953d960cf193883d97a4a9fea`.
- **Purpose:** One row per XML `ADDRESS_RANGE` whose parent is a `FUNCTION`, preserving inclusive range bounds and XML line number.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `FUNCTION/ADDRESS_RANGE` elements.
- **Logical record count:** 10,508 data rows; every one of the 374 functions has at least one range. `FUN_0042dec0` has 394 ranges.
- **Important columns (exact header):** `Function Address`, `Function Name`, `Library Function`, `Range Index`, `Range Start`, `Range End`, `XML Source Line`.
- **Primary lookup keys:** Composite `(Function Address, Range Index)` is unique by construction; for address containment, inspect numeric `Range Start`/`Range End`.
- **Cross-reference keys:** `Function Address` → `Function_Index.csv` `Function Address`; `Range Start`/`Range End` are inclusive address bounds; `XML Source Line` → the range element in `ROGUESPEAR.xml`.
- **Known limitations:** Only ranges whose XML parent is `FUNCTION` are included. The XML also contains 9 other `ADDRESS_RANGE` elements under `FRAGMENT` (total XML count 10,517 in `XML_Inspection.json`); those 9 are intentionally not part of the function range dataset. No range overlap was detected among the 10,508 function ranges.

#### `Analysis/Function_Index_Reconciliation.md`

- **Category / verification status:** Phase 1 reconciliation narrative report; read and verified in Phase 1; hash unchanged: `73a1389fbf232af75cd9e54249a6476d1ac3ba687ad46e9aa761d7f3e3c12d82`.
- **Purpose:** Records the methodology, source hashes, counts, comparison invariants, known-function checks, XML-only address list, and limitations for building the canonical function index and range CSV.
- **Source export:** Summarizes `GhidraExport/ROGUESPEAR.c`, `GhidraExport/ROGUESPEAR.xml`, `Analysis/Function_Index_candidate.csv`, and `tools/extract_ghidra_functions.py`.
- **Logical record count:** Not a tabular dataset; a Markdown report.
- **Important sections/fields:** source SHA-256 table; extraction/matching methodology; record and classification counts; Comparison A (C vs all XML) and Comparison B (C vs non-library XML); unmatched address list; known-function verification; limitations.
- **Primary lookup keys:** Not applicable; key facts are the documented address lists (`0x00408500`, `0x0040d6a0`, `0x0041ab90`, `0x00422b50` for XML-only non-library; 16 library addresses) and comparison counts.
- **Cross-reference keys:** References the same function addresses and lines as the two function CSVs.
- **Known limitations:** Historical Phase 1 report; it describes the index construction, not game semantics. The four XML-only non-library functions remain lacking C entries.

#### `Analysis/Function_Index_candidate.csv`

- **Category / verification status:** Candidate C-side extraction input; preserved unchanged. SHA-256 `c7082eb7359383511afeb1a9e38d2de5f6d3fd6dde317ff32e5850c46ae9f8bb`. All 354 rows were previously cross-checked against `tools/extract_ghidra_functions.py --list-all` with exact address, symbol, start-line, and end-line agreement; all 354 `Parse Status` values are `brace-balanced`.
- **Purpose:** Original C-source function candidate index used as the C-side starting point for the canonical union index.
- **Source export:** `GhidraExport/ROGUESPEAR.c`.
- **Logical record count:** 354 data rows plus header; 354 unique addresses.
- **Important columns (exact header):** `Function Symbol`, `Function Address`, `Signature`, `Start Line`, `End Line`, `Body Start Line`, `Body End Line`, `Parse Status`.
- **Primary lookup keys:** `Function Address` (unique); `Function Symbol` also unique.
- **Cross-reference keys:** `Function Address` → canonical `Function_Index.csv` `Function Address` and `Function_Address_Ranges.csv`; `Start Line`/`End Line`/body lines → `ROGUESPEAR.c`.
- **Known limitations:** C-only candidate list: it does not contain the 20 XML-only functions and cannot represent XML library-only or XML-only records. `Signature` is decompiler output, not proof of runtime calling convention or type correctness.

### B2. Datatype datasets

#### `Analysis/DataTypes.csv`

- **Category / verification status:** Validated extraction output (structure/count/source-hash and JSON/CSV correspondence checked). SHA-256 `546b6d1904a0dc151d2b9d70a59c4e1d838430dfafa690921b332b908e736e8f`.
- **Purpose:** Flat index of top-level Ghidra `DATATYPES` records (`STRUCTURE`, `UNION`, `TYPE_DEF`, `FUNCTION_DEF`, `ENUM`) with summary counts, sizes, lines, and embedded child JSON.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `DATATYPES` section, via `tools/extract_ghidra_datatypes.py`.
- **Logical record count:** 126 data rows: 39 `STRUCTURE`, 4 `UNION`, 80 `TYPE_DEF`, 2 `FUNCTION_DEF`, 1 `ENUM`. (Component total 300; member total 255; enum-entry total 37; parameter total 4.)
- **Important columns (exact header):** `Record Type`, `Name`, `Namespace`, `Size`, `Data Type`, `Data Type Namespace`, `Variable Length`, `Member Count`, `Enum Entry Count`, `Parameter Count`, `Return Type`, `Return Type Namespace`, `Return Type Size`, `XML Start Line`, `XML End Line`, `Attributes JSON`, `Child Records JSON`.
- **Primary lookup keys:** Composite `(Record Type, Name, Namespace)` unique (126/126). `Name` alone is not unique: `FARPROC` and `WNDPROC` each occur in two records.
- **Cross-reference keys:** `Name` + `Namespace` + `Record Type` → `DataType_Components.csv` parent columns; XML line fields → `ROGUESPEAR.xml`; `Data Type` / `Data Type Namespace` and `Return Type` refer to named types.
- **Known limitations:** `Variable Length` is empty for all rows. Many fields such as `Size`, `Member Count`, `Enum Entry Count`, `Parameter Count`, and return-type fields are populated only where present in the XML. These are Ghidra/win32 datatype definitions, not verified game-specific structures.

#### `Analysis/DataType_Components.csv`

- **Category / verification status:** Validated extraction output. SHA-256 `8fefa80d1193e37a5ecae312431ad44aea875af0ec383776f0770cac66e37aac`.
- **Purpose:** Flat index of direct and nested component records belonging to the 126 datatype records.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` datatype children.
- **Logical record count:** 300 data rows: 255 `MEMBER`, 37 `ENUM_ENTRY`, 4 `PARAMETER`, 2 `RETURN_TYPE`, 2 `REGULAR_CMT`. Parent record types: 246 `STRUCTURE`, 9 `UNION`, 8 `FUNCTION_DEF`, 37 `ENUM`. 21 rows have non-empty `Nested Children JSON`.
- **Important columns (exact header):** `Parent Record Type`, `Parent Name`, `Parent Namespace`, `Parent XML Start Line`, `Component Type`, `Component Index`, `Component XML Start Line`, `Component XML End Line`, `Attributes JSON`, `Text`, `Nested Children JSON`.
- **Primary lookup keys:** Composite `(Parent Record Type, Parent Name, Parent Namespace, Component Index)` unique (300/300). For a structure's members, filter `Parent Record Type=STRUCTURE`, `Parent Name`, and `Parent Namespace`, then order by `Component Index`.
- **Cross-reference keys:** Parent tuple → `DataTypes.csv` `(Record Type, Name, Namespace)`; `Attributes JSON` contains component attributes such as `DATATYPE`, `DATATYPE_NAMESPACE`, `NAME`, `OFFSET`, `SIZE`; XML line columns → `ROGUESPEAR.xml`.
- **Known limitations:** `Attributes JSON` key sets vary by component type; `Text` is populated only for 23 rows (comments/other text-bearing components). Nested children are stored as JSON text rather than additional flattened rows beyond the 300 direct records. Parent names must be resolved together with namespace and record type.

#### `Analysis/DataTypes.json`

- **Category / verification status:** Validated extraction output; JSON syntax valid; source SHA-256 matches current XML; 126 top-level records match CSV key fields; 300 embedded child records match component total. SHA-256 `894082dd287b641823452ba521e0fd1e66f115b1dbb9b6fd57b60677faa7f303`.
- **Purpose:** Structured JSON representation of the datatype extraction with source/parser metadata, summary counts, and nested children.
- **Source export:** `GhidraExport/ROGUESPEAR.xml`; `source.path` records the historical project path with a space, while `source.sha256` matches the current XML hash.
- **Logical record count:** Top-level `records` array length 126; nested child records total 300; `summary.record_counts` = `{"ENUM": 1, "FUNCTION_DEF": 2, "STRUCTURE": 39, "TYPE_DEF": 80, "UNION": 4}`.
- **Important JSON fields:** top-level `schema_version` (1), `source` (`path`, `file_name`, `size_bytes`, `line_count_lf`, `sha256`, `expected_sha256_supplied`, `sha256_match`, `parser`, `external_entity_resolution`), `summary` (`top_level_record_count`, `record_counts`, `component_record_count`, `member_count`, `enum_entry_count`, `parameter_count`, `unknown_direct_child_record_types`), `records` (each with `tag`, `attributes`, `xml_start_line`, `xml_end_line`, `text`, `children`).
- **Primary lookup keys:** Records by `(tag, attributes.NAME, attributes.NAMESPACE)`; child records by parent record and child order/name.
- **Cross-reference keys:** `xml_start_line`/`xml_end_line` → `ROGUESPEAR.xml`; `attributes.NAME`/`NAMESPACE` → `DataTypes.csv` and `DataType_Components.csv`.
- **Known limitations:** Same semantic caveats as the CSV; `source.path` contains a legacy path spelling, so use the SHA-256 rather than the path text for provenance.

### B3. Global data and symbol datasets

#### `Analysis/Global_Data_Candidates.csv`

- **Category / verification status:** Candidate reference material (evidenced extraction, not verified variables). SHA-256 `fcd1b0608fd20a00da22bd6f302061ba01c0867e5ea3c93e9079fc767ce4df0d`. Read back 3,811 rows; unique addresses; Address/Datatype/Size agree with `Attributes JSON`; all addresses are outside function ranges.
- **Purpose:** Index of all `DEFINED_DATA` records, with candidate type/size metadata and exact-address symbol matches.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `DEFINED_DATA` records, via `tools/extract_globals.py`.
- **Logical record count:** 3,811 data rows; 20 distinct `Data Type` values; 30 rows have `Matching Symbol Count=1`, 3,781 have `Matching Symbol Count=0`.
- **Important columns (exact header):** `Address`, `Data Type`, `Data Type Namespace`, `Size`, `Matching Symbol Count`, `Matching Symbols JSON`, `XML Start Line`, `XML End Line`, `Attributes JSON`, `Child Metadata JSON`, `Interpretation Note`.
- **Primary lookup keys:** `Address` unique (3,811/3,811).
- **Cross-reference keys:** `Address` → `Extracted_Strings.csv` `Address` (371 addresses are a subset) and → `Global_Symbol_Correlation.csv` `Address` by exact address (30 addresses have matches); `XML Start Line` → `ROGUESPEAR.xml`; `Matching Symbols JSON` duplicates the matched symbol record metadata.
- **Known limitations:** The 30 symbol matches are exact-address correlations only, not proof that the symbol names the semantic game variable. `Child Metadata JSON` is `[]` on all 3,811 rows, so no child metadata is populated here. The uniform `Interpretation Note` explicitly says symbol matches are correlations only. Do not treat these records as verified game variables.

#### `Analysis/Global_Symbol_Correlation.csv`

- **Category / verification status:** Candidate reference material (extraction/correlation). SHA-256 `f2d8c2ed05e33acb008728084d8dd134d321f7719daf6220738aea11bbc25e11`. Read back 518 rows; 215 unique addresses; 30 duplicate-address groups; 30 rows have `Matching Defined Data Count=1` and 488 have `0`.
- **Purpose:** Index of all `SYMBOL` records marked as global, including symbols without matching `DEFINED_DATA` and multiple symbols sharing one address.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `SYMBOL` records, via `tools/extract_globals.py`.
- **Logical record count:** 518 data rows; `Symbol Type=global` on all rows; `Source Type`: 514 `ANALYSIS`, 4 `IMPORTED`; `Primary`: 215 `y`, 303 `n`; 215 unique addresses.
- **Important columns (exact header):** `Address`, `Name`, `Namespace`, `Symbol Type`, `Source Type`, `Primary`, `Mangled`, `Matching Defined Data Count`, `Matching Defined Data JSON`, `XML Start Line`, `XML End Line`, `Attributes JSON`.
- **Primary lookup keys:** No single address key because symbols can share addresses; use `Address` + `Name`/`Namespace` or the unique per-record `XML Start Line` (518 unique) to select records. The 30 duplicated addresses include high-multiplicity groups such as `0041e28c` (65 records), `0041c9da` (56 records), and `0041ab24` (45 records); always preserve all rows at an address.
- **Cross-reference keys:** `Address` → `Global_Data_Candidates.csv` `Address` by exact address; `Matching Defined Data JSON` embeds matching data record metadata; `XML Start Line` → `ROGUESPEAR.xml`; `Attributes JSON` contains original `ADDRESS`, `NAME`, `NAMESPACE`, `PRIMARY`, `SOURCE_TYPE`, `TYPE`.
- **Known limitations:** `Mangled` is empty on every row. `Namespace` is empty on 20 rows. Address correlation is not semantic identity. Some symbols fall inside function ranges (413 rows; 397 in non-library functions and 16 in library functions) and are internal switch/label symbols; their presence is not evidence of an inter-function reference.

#### `Analysis/Globals_Extraction.json`

- **Category / verification status:** Candidate reference material JSON extraction; syntax valid, source SHA-256 matches current XML, arrays correspond to the two CSVs. SHA-256 `60b151048cdc1d2b537895f26b952613e2ddcf3913aa55e06839440ce5173127`.
- **Purpose:** Structured source for the data-record, symbol-record, and address-correlation extraction, with explicit method statement and address counts.
- **Source export:** `GhidraExport/ROGUESPEAR.xml`; `source.path` uses the historical path spelling with a space; `source.sha256` matches current XML.
- **Logical record count:** `data_records` 3,811; `symbol_records` 518; `address_correlations` 3,996 keys. Correlation entries: 30 have both data and symbol counts greater than zero, 3,781 have data only, 185 have symbol only.
- **Important JSON fields:** top-level `schema_version` (1), `source` (`path`, `sha256`, `size_bytes`), `method`, `data_records`, `symbol_records`, `address_correlations` (keyed by 8-hex-digit address without `0x`; each value has `defined_data_count`, `symbol_count`). Record objects carry `tag`, `attributes`, `xml_start_line`, `xml_end_line`, `text`, `children`.
- **Primary lookup keys:** Address keys in `address_correlations` for direct counts; record arrays by `attributes.ADDRESS` (plus name/line for duplicate symbol addresses).
- **Cross-reference keys:** Correlated address keys normalize to CSV `Address` values; record XML lines point to `ROGUESPEAR.xml`.
- **Known limitations:** `address_correlations` contains counts only, not full matched record payloads (the CSVs embed those payloads). Method explicitly states no semantic global-variable inference is performed.

#### `Analysis/Globals.csv`

- **Category / verification status:** Older candidate placeholder, not a validated extraction output. SHA-256 `2967cc67995d4544b676d0c7cd47858087890e9e344c13215eed22cca94182e1`. Header plus 3 data rows; the third row is the literal placeholder `... [additional global variables from XML <variable> elements]`.
- **Purpose:** Older illustrative sample table; `tools/README.txt` notes that extraction outputs intentionally use other names to avoid overwriting older candidate indexes.
- **Source export:** Not evidenced by an extraction tool; appears to be a hand-written placeholder.
- **Logical record count:** 3 data rows including 1 literal ellipsis placeholder row (effectively 2 sample rows).
- **Important columns (exact header):** `Name`, `Type`, `Address`, `Size`.
- **Primary lookup keys / cross-reference keys:** Do not use for lookup; `Address` values `0x004314c8` and `0x00435538` are only illustrative sample strings.
- **Known limitations:** Incomplete and not verifiable as extracted data; the literal placeholder row has only one CSV field rather than matching the four-column header, so it cannot be treated as a valid data record. Do not use this file as evidence for globals.

### B4. String datasets

#### `Analysis/Extracted_Strings.csv`

- **Category / verification status:** Validated extraction output (structure/count/source-hash/JSON correspondence checked). SHA-256 `c6ca75e157002c0d4ecadba714f96ba8149fed522ea11d60e32abca491293e94`. Read back 371 rows, unique addresses, all `DECODED`.
- **Purpose:** String-like `DEFINED_DATA` records decoded from mapped backing bytes, preserving address, encoding, raw bytes, and mapping metadata.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` string-like `DEFINED_DATA` records plus `GhidraExport/ROGUESPEAR.bytes` backing bytes; generated by `tools/extract_strings.py`.
- **Logical record count:** 371 data rows. Data types: `string` 249, `TerminatedCString` 121, `unicode` 1. Encodings: `utf-8` 370, `utf-16le` 1. `Read Status`: `DECODED` 371.
- **Important columns (exact header):** `Address`, `Data Type`, `Data Type Namespace`, `Size`, `Resolved File`, `File Offset`, `Encoding`, `Decoded Text`, `Raw Bytes Hex`, `Read Status`, `XML Start Line`, `XML End Line`, `Memory Mapping JSON`, `Attributes JSON`.
- **Primary lookup keys:** `Address` unique (371/371). For content lookup use `Decoded Text`; preserve encoding when interpreting (`utf-16le` row at `0x0042f0de`).
- **Cross-reference keys:** `Address` → `Global_Data_Candidates.csv` `Address` (all 371 are present there); `XML Start Line` → `ROGUESPEAR.xml`; `File Offset`/`Memory Mapping JSON` → `ROGUESPEAR.bytes`; `Attributes JSON` holds original datatype/size attributes.
- **Known limitations:** Only string-like `DEFINED_DATA` records were selected; it is not a general scan of all possible strings, and decompiler labels are not used as string evidence. All 371 are decoded from the supplied backing file, but this still covers only records present in the XML. No function reference links exist; all string addresses are outside function ranges.

#### `Analysis/Strings_Extraction.json`

- **Category / verification status:** Validated extraction output JSON; syntax valid, source SHA-256 matches current XML, 371 record addresses correspond to CSV order. SHA-256 `fbb24cf667ed8b6678ad4f670b9892a6c8244bb2fcc19b3ed3530583eb3d1fa6`.
- **Purpose:** Structured JSON form of the string extraction with source metadata, backing-file resolution, and mapping details.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` and `GhidraExport/ROGUESPEAR.bytes`; `source.path` and `backing_file_override` use the historical path spelling with a space.
- **Logical record count:** `records` length 371; all `read_status=DECODED`.
- **Important JSON fields:** top-level `schema_version` (1), `source` (`path`, `sha256`, `size_bytes`, `program_name`, `image_base`), `backing_file_override`, `string_datatypes_included` (`["string","terminatedcstring","unicode"]`), `method`, `records`. Each record has `tag`, `attributes`, `xml_start_line`, `xml_end_line`, `memory_mapping` (`section_name`, `section_address_start`, `section_address_end_exclusive`, `file_name`, `file_offset_for_record`, `mapping_xml_start_line`), `read_status`, `resolved_file`, `file_offset`, `encoding`, `decoded_text`, `raw_bytes_hex`.
- **Primary lookup keys:** Record `attributes.ADDRESS` / `xml_start_line`; list index matches CSV row order.
- **Cross-reference keys:** `attributes.ADDRESS` → `Extracted_Strings.csv` `Address`; `xml_start_line` → XML; `memory_mapping.mapping_xml_start_line` → XML memory section.
- **Known limitations:** Same as CSV; historical source path differs from current project path text while hashes match.

#### `Analysis/Strings.csv`

- **Category / verification status:** Older candidate placeholder, not validated. SHA-256 `a56c20f24195736cf95b0274d9929db59b2d6bfbe8361acee48b17866129b5b9`. Header plus 3 data rows; third is the literal placeholder `... [additional string literals from XML <variable> elements]`.
- **Purpose:** Older illustrative sample table.
- **Source export:** Not evidenced by an extraction tool; hand-written placeholder.
- **Logical record count:** 3 data rows including 1 literal ellipsis placeholder row (effectively 2 sample rows).
- **Important columns (exact header):** `Address`, `String Value`.
- **Primary lookup / cross-reference keys:** Do not use for lookup; addresses are sample values only.
- **Known limitations:** Incomplete and non-authoritative; the literal placeholder row has only one CSV field rather than matching the two-column header, so it cannot be treated as a valid data record. Do not use this file as evidence for string content.

### B5. Reference, external library, and relocation datasets

#### `Analysis/Extracted_References.csv`

- **Category / verification status:** Validated extraction output (structure/count/source-hash/JSON correspondence checked). SHA-256 `5740994b31a006010b442517b1073b87053e19eb38f0fd05eda1a664176399e2`. Read back 391 rows, all `Reference Type=EXT_LIBRARY_REFERENCE`, all addresses unique.
- **Purpose:** Records every extracted item under `PROGRAM/MARKUP`; in this export that is 391 external-library reference records.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `PROGRAM/MARKUP` elements; generated by `tools/extract_references.py`.
- **Logical record count:** 391 data rows; `User Defined=n` on all; `Operand Index=0x0` on 163 rows and empty on 228; 117 distinct `Library Label` values; library program distribution: `KERNEL32.DLL` 349, `USER32.DLL` 28, `ADVAPI32.DLL` 11, `VERSION.DLL` 3.
- **Important columns (exact header):** `Reference Type`, `Address`, `Target Address`, `Base Address`, `Operand Index`, `User Defined`, `Primary`, `Stack Pointer Offset`, `Frame Pointer Offset`, `Library Program Name`, `Library Label`, `Library Ordinal`, `Library Address`, `Equate Name`, `Equate Value`, `XML Start Line`, `XML End Line`, `Attributes JSON`, `Text`.
- **Primary lookup keys:** `Address` unique (391/391); each `Address` is the instruction/program address where the reference occurs.
- **Cross-reference keys:** `Address` → numeric containment in `Function_Address_Ranges.csv` ranges (for source function); `Library Program Name` → `External_Libraries.csv` `Name` (all 391 values found among the four library names); `XML Start Line`/`XML End Line` → `ROGUESPEAR.xml`; `Attributes JSON` preserves original `ADDRESS`, `OPERAND_INDEX` when present, `USER_DEFINED`, `LIB_PROG_NAME`, `LIB_LABEL`, `LIB_ADDR`.
- **Known limitations:** `Target Address`, `Base Address`, `Primary`, `Stack Pointer Offset`, `Frame Pointer Offset`, `Library Ordinal`, `Equate Name`, `Equate Value`, and `Text` are empty for all 391 rows. `USER_DEFINED=n` on all rows. This dataset does not contain memory references, string references, direct function references, or explicit call records. `Library Address` is the external-library target address (`LIB_ADDR`), not a main-program function address. 118 records have source addresses outside all indexed function ranges and remain unresolved for source-function attribution.

#### `Analysis/External_Libraries.csv`

- **Category / verification status:** Validated extraction output; syntax/count/source/JSON correspondence checked. SHA-256 `ac02a1226e714bd5721c1ccd96673726ebc2de69b0555e9966fb1d4a71b6c9a4`.
- **Purpose:** Table of external libraries declared in the XML external library table.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `EXT_LIBRARY_TABLE` `EXT_LIBRARY` elements.
- **Logical record count:** 4 data rows: `KERNEL32.DLL` (XML line 32845), `USER32.DLL` (32846), `ADVAPI32.DLL` (32847), `VERSION.DLL` (32848).
- **Important columns (exact header):** `Name`, `Path`, `XML Start Line`, `XML End Line`, `Attributes JSON`.
- **Primary lookup keys:** `Name` unique (4/4).
- **Cross-reference keys:** `Name` → `Extracted_References.csv` `Library Program Name`; `XML Start Line` → `ROGUESPEAR.xml`; `Attributes JSON` preserves `NAME` and `PATH`.
- **Known limitations:** `Path` is empty on all four rows. These are library table names, not library function definitions; there are no per-library function records here.

#### `Analysis/Relocations.csv`

- **Category / verification status:** Validated extraction output (faithful fields/count/source/JSON correspondence checked). SHA-256 `c6cbf4c936006b407cbf7f3e58ab7f9b741780d5c9dc4e4267f3a86adbd5264a`. Read back 2,304 rows; 2,302 unique addresses; 2 duplicate addresses (`00434000`, `00435000` each appear twice with different `Type` and XML lines).
- **Purpose:** All `RELOCATION` records from the XML relocation table.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` `RELOCATION_TABLE` `RELOCATION` elements.
- **Logical record count:** 2,304 data rows; `Type`: `0x3` on 2,276 rows, `0x0` on 28 rows. `XML Start Line` unique on all 2,304 rows.
- **Important columns (exact header):** `Address`, `Status`, `Type`, `Value`, `Bytes`, `Symbol Name`, `XML Start Line`, `XML End Line`, `Attributes JSON`.
- **Primary lookup keys:** `XML Start Line` unique per record; `Address` is not unique because two addresses have two relocation records each. For address lookups return all records at that address.
- **Cross-reference keys:** `Address` can be tested against numeric `Function_Address_Ranges.csv` ranges for location correlation (1,049 rows fall within some function range; 2 equal a function entry point; 1,255 fall outside all ranges). `XML Start Line`/`XML End Line` → `ROGUESPEAR.xml`; `Attributes JSON` preserves original `ADDRESS`, `TYPE`, `VALUE`.
- **Known limitations:** `Status`, `Value`, `Bytes`, and `Symbol Name` are empty on all 2,304 rows. `Value` is also empty in `Attributes JSON`. A relocation address inside a function range identifies only where the relocation record is located; it does not identify a call, data reference, or relationship target. These records cannot establish function-to-function or function-to-data relationships from the available fields.

#### `Analysis/References_Extraction.json`

- **Category / verification status:** Validated extraction output JSON; syntax valid, source SHA-256 matches current XML, arrays match the three CSVs. SHA-256 `65fc97cd0daec2b44e8cb5860fc737e7fcc9469a84a984b66ce6fe484b37d05d`.
- **Purpose:** Combined structured JSON source for markup references, external libraries, and relocations, with method and source metadata.
- **Source export:** `GhidraExport/ROGUESPEAR.xml`; `source.path` uses historical path spelling with a space, `source.sha256` matches current XML.
- **Logical record count:** `markup_references` length 391; `external_libraries` length 4; `relocations` length 2,304.
- **Important JSON fields:** top-level `schema_version` (1), `source` (`path`, `sha256`, `size_bytes`), `method`, `markup_references`, `external_libraries`, `relocations`. Each array item has `tag`, `attributes`, `xml_start_line`, `xml_end_line`, `text`, `children`.
- **Primary lookup keys:** Records by tag/attributes (`ADDRESS`, `LIB_PROG_NAME`+`LIB_LABEL`, etc.) or XML line.
- **Cross-reference keys:** Same as the corresponding CSV files; attributes preserve original XML names.
- **Known limitations:** Method line explicitly states that no additional call graph or control-flow semantics are inferred. Only 391 markup references exist in the XML; most optional reference attributes are absent as documented for the CSV.

### B6. XML metadata and auxiliary datasets

#### `Analysis/XML_Inspection.json`

- **Category / verification status:** Validated parser/metadata output; JSON syntax valid, source SHA-256 matches current XML, parser status `complete`, warnings `[]`, parsing errors `[]`. SHA-256 `9a9a34b06504586bda1bf44ce2d40a5bfd490ba71a0fe690568da363384c8028`.
- **Purpose:** Structural inventory of the XML: element counts, parent-child cardinalities, attribute schemas, structural patterns, duplicate groups, text content summary, and examples. It is metadata about the XML, not a function-relationship table.
- **Source export:** `GhidraExport/ROGUESPEAR.xml` via `tools/xml_inspector.py` (`tool.name=xml_inspector.py`, `tool.version=1.0.0`, `tool.parser=xml.parsers.expat`).
- **Logical record count:** `summary`: 31,574 total elements, 50 unique element names, 54 parent-child relationship types, 145 structural pattern types, 209 exact duplicate groups. Key `element_counts`: 374 `FUNCTION`, 10,517 `ADDRESS_RANGE` (10,508 under `FUNCTION` + 9 under `FRAGMENT`), 374 `STACK_FRAME`, 1,246 `STACK_VAR`, 15 `REGISTER_VAR`, 3,811 `DEFINED_DATA`, 518 `SYMBOL`, 391 `EXT_LIBRARY_REFERENCE`, 4 `EXT_LIBRARY`, 2,304 `RELOCATION`, 39 `STRUCTURE`, 4 `UNION`, 80 `TYPE_DEF`, 1 `ENUM`, 37 `ENUM_ENTRY`, 255 `MEMBER`, 4 `PARAMETER`, 2 `FUNCTION_DEF`.
- **Important JSON fields:** `tool`, `source` (`path`, `size_bytes`, `sha256`, `line_count`), `document` (`root_element`, `xml_declaration`, `doctype`, `namespace_declarations`), `parsing` (`status`, `external_entity_resolution`), `summary`, `element_counts`, `parent_child_relationships`, `attribute_schemas`, `structural_patterns`, `exact_duplicate_groups`, `text_content`, `element_examples`, `warnings`, `parsing_errors`.
- **Primary lookup keys:** Look up element metadata by element name in the enumerated maps and lists; parent-child pairs by `(parent, child)`.
- **Cross-reference keys:** XML line numbers in `structural_patterns.sample_start_lines` and `exact_duplicate_groups.sample_start_lines` point to `ROGUESPEAR.xml`; element counts reconcile with extraction counts only when parent context is respected (notably `ADDRESS_RANGE`).
- **Known limitations:** Aggregate metadata; no individual source records, addresses, or function ownership. Its `ADDRESS_RANGE` total is 10,517, not the 10,508 function-owned ranges, because it counts all XML elements regardless of parent.

#### `Analysis/Inventory/GameData_Inventory.csv`

- **Category / verification status:** Auxiliary candidate inventory; structural read-back only; SHA-256 `c4407da7ef6eb535e99fb46e46ae37bf780a7f5b490e58aaf036f68af4cf6169`.
- **Purpose:** Inventory listing files under `GameData/` with relative path, directory, filename, extension, and size.
- **Source export:** `GameData/` filesystem listing (outside `GhidraExport/`).
- **Logical record count:** 9,454 data rows plus header, 6 columns, no row-width mismatches observed.
- **Important columns (exact header):** `Relative Path`, `Directory`, `Filename`, `Extension`, `Size (Bytes)`, `Size (Human Readable)`.
- **Primary lookup keys:** `Relative Path`; secondary lookups by `Filename` or `Extension`.
- **Cross-reference keys:** `Relative Path` / `Filename` point to GameData files; not linked to Ghidra function addresses.
- **Known limitations:** File-system inventory, not game data content or function evidence. Both this file and the `_corrected` file exist with the same observed row/column counts; the difference between them was not analyzed here.

#### `Analysis/Inventory/GameData_Inventory_corrected.csv`

- **Category / verification status:** Auxiliary candidate inventory; structural read-back only; SHA-256 `19b9e8656e6af9679055db0fe734f771b89ef42c0424a98f9066b830d83a3c12`.
- **Purpose:** Corrected companion GameData file inventory.
- **Source export:** `GameData/` filesystem listing.
- **Logical record count:** 9,454 data rows plus header, 6 columns.
- **Important columns (exact header):** `Relative Path`, `Directory`, `Filename`, `Extension`, `Size (Bytes)`, `Size (Human Readable)`.
- **Primary lookup keys / cross-reference keys:** Same as `GameData_Inventory.csv`; use `Relative Path` to match GameData files.
- **Known limitations:** Corrected status is only relative to the companion file; the exact correction was not re-derived in this phase. Not a function reference dataset.

#### `Analysis/Inventory/T-002_Inventory_Report.md`

- **Category / verification status:** Earlier preliminary report, not authoritative; read in full; SHA-256 `2abfd8c5f27a6f157808b838bab2c0038f1741c13ce6d8a784480771a420ca1a`.
- **Purpose:** Records an earlier T-002 inventory of Ghidra exports and preliminary file observations.
- **Source export:** Earlier inspection of `GhidraExport/` files.
- **Logical record count:** Narrative Markdown report, not tabular.
- **Important sections:** preliminary function inventory (reports 56 function definitions), XML correlation, TXT correlation, bytes limitations, GZF handling, inventory summary.
- **Primary lookup / cross-reference keys:** Not applicable for lookup; references historical examples such as `FUN_0040aae2`.
- **Known limitations:** Superseded by the canonical 374-function index; the earlier 56-function count is not the canonical function count. Report also uses a path spelling with a space. Do not use its counts for current lookups.

#### `Analysis/Inventory/T-002_Final_Report.md`

- **Category / verification status:** Earlier preliminary verification report, not authoritative; read in full; SHA-256 `4483382ed364289f502c37987fc0e41d9f3ec48f612983ad72e96a1f8d91f7b8`.
- **Purpose:** Records earlier spot checks for `FUN_0042dec0` and `FUN_0042e913` and the earlier 56-function counting methodology.
- **Source export:** Earlier inspection of `GhidraExport/ROGUESPEAR.c` and `.xml`.
- **Logical record count:** Narrative Markdown report, not tabular.
- **Important sections:** analysis-directory identification (historical path spelling with a space), function verification examples, counting methodology, XML correlation, unresolved details.
- **Primary lookup / cross-reference keys:** Not applicable; known addresses/line numbers are historical spots that should be checked against current `Function_Index.csv`.
- **Known limitations:** Preliminary counts and historical paths must not override the canonical Phase 1 function index.

### B7. Phase 2 outputs

#### `Analysis/Reference_Index.md`

- **Category / verification status:** Phase 2 output; this document.
- **Purpose:** Central navigation, dataset catalogue, cross-reference guide, lookup recipes, and limitations.
- **Source export:** Synthesized from the files catalogued above; no new extraction.
- **Logical record count:** Narrative Markdown document; one row per catalogued file description.
- **Important sections:** overview, dataset catalogue, cross-reference guide, search instructions, limitations.
- **Primary lookup keys / cross-reference keys:** File path → dataset entry; column/JSON field names → search instructions.
- **Known limitations:** Documentation is only as current as the files it references; candidate material is explicitly marked.

#### `Analysis/Function_Relationships.csv`

- **Category / verification status:** Phase 2 output derived only from existing datasets. Read back and cross-checked against `Extracted_References.csv`, `Function_Address_Ranges.csv`, `Function_Index.csv`, and `External_Libraries.csv` during validation.
- **Purpose:** Preserves all 391 `EXT_LIBRARY_REFERENCE` records as function-level relationships where the source reference address falls inside exactly one canonical function range, and preserves 118 unresolved-source references without discarding them. No direct calls, memory references, string references, global-data references, or relocation targets are invented.
- **Source export:** `Analysis/Extracted_References.csv` (source records), `Analysis/External_Libraries.csv` (library name lookup), `Analysis/Function_Address_Ranges.csv` (source function containment), `Analysis/Function_Index.csv` (canonical function identity).
- **Logical record count:** 391 data rows plus header; 273 with resolved source function across 100 functions, 118 with unresolved source function. Mapped source functions: 268 references point to matched functions and 5 to XML-only functions (`0x0041ab90` `entry` and `0x00422b50` `KERNEL32.DLL::RtlUnwind`). No source address mapped to more than one function.
- **Important columns (exact header):** `Source Function Address`, `Source Function Name`, `Source Reference Address`, `Relationship Type`, `Target Address`, `Target Symbol or Name`, `Target Function Address`, `Target Match Status`, `Source Reference Type`, `Evidence Source`, `Evidence Record Information`, `Confidence or Evidence Status`.
- **Primary lookup keys:** `Source Reference Address` (391 unique, matching `Extracted_References.Address`); composite lookup by `Source Function Address` + `Source Reference Address`.
- **Cross-reference keys:** `Source Function Address` → `Function_Index.csv` `Function Address` and `Function_Address_Ranges.csv`; `Source Function Name` is the canonical `Function_Index.csv` `XML Name` value; `Source Reference Address` → `Extracted_References.csv` `Address`; `Target Symbol or Name` = original `Library Label`; `Target Address` = original `Library Address` (`LIB_ADDR`); evidence field preserves XML lines and `Attributes JSON`; `Source Reference Type` = original `Reference Type`.
- **Relationship type vocabulary used:** Only `external_library_reference`. `Target Function Address` is empty for all rows because target values are external-library addresses, none of which equals or falls within a main-program function entry/range; `Target Match Status` is `external-library` on all rows.
- **Evidence status vocabulary used:** `OBSERVED` when the source reference address lies in exactly one canonical function address range; `UNRESOLVED` when the source reference address lies outside every canonical function address range. No `AMBIGUOUS` rows exist in this dataset.
- **Known limitations:** The CSV establishes the source function containing a reference instruction address, not that the referenced DLL routine is called at runtime or that control-flow semantics have been validated. All 118 unresolved rows are preserved with blank source-function fields; their absence from ranges is not explained by the available data.

---

## C. Cross-reference guide

### How relationships were classified

A relationship is recorded in `Function_Relationships.csv` only when the existing extracted record itself supplies both a source location and a target label/address. The source function is resolved by numeric containment of `Extracted_References.csv` `Address` within a canonical `Function_Address_Ranges.csv` range. Target function matching is checked only by exact entry-point address in `Function_Index.csv`; range membership without entry-point equality is recorded as a distinct position when applicable.

| Navigation | Joining fields / method | Relationship class | Caveat |
|---|---|---|---|
| Function address → canonical function record | Normalize to `0x` + 8 lowercase hex; match `Function_Index.csv` `Function Address` (or match `XML Entry Point` after stripping `0x`). | Direct identity | `Function_Address_Ranges.csv` and `Extracted_References.csv` use the same address spelling convention with appropriate `0x` normalization. |
| Function → its address ranges | Match `Function_Address_Ranges.csv` `Function Address` exactly to `Function_Index.csv` `Function Address`; order by `Range Index`; test numeric `Range Start <= address <= Range End`. | Direct membership | Ranges are inclusive. Currently no ranges overlap, but a future reuse must preserve ambiguity if a source address falls in multiple ranges. |
| Function → its XML source record | `Function_Index.csv` `XML Source Line` and `Function_Address_Ranges.csv` `XML Source Line` → physical lines in `ROGUESPEAR.xml`. | Direct source trace | XML line numbers are physical start-tag lines, not logical record indices. |
| Function → its C source record | `Function_Index.csv` `C Start Line`/`C End Line` and body lines, or `Function_Index_candidate.csv` lines → `ROGUESPEAR.c`. | Direct source trace | XML-only functions have no C lines and no C signature in the canonical index. |
| Function → datatype definitions | No direct key exists in the function datasets. Only names appearing inside `C Signature` or XML `TYPEINFO_CMT` text can be compared with `DataTypes.csv` `Name`; that is a textual/possible association only. `DataType_Components.csv` connects to `DataTypes.csv` via parent type/name/namespace. | Potential / textual only for function links; direct structural link for datatype↔component | Do not claim a function uses a datatype merely because a type name appears in a signature or because the XML mentioned a type. The canonical index does not expose structured function-to-datatype edges. |
| Function → global data candidates | No source-function reference records exist for globals. `Global_Data_Candidates.csv` `Address` values are all outside function ranges, and no record links a function instruction to a global data address. | Not established | Only `Global_Data_Candidates.csv` ↔ `Global_Symbol_Correlation.csv` exact-address correlation exists (30 shared addresses); that is not a function dependency. |
| Function → string literals | No source-function reference records exist for strings. `Extracted_Strings.csv` `Address` values are all outside function ranges. | Not established | Strings can be linked to `Global_Data_Candidates.csv` by exact `Address` (371 subset), but not to a containing function without an instruction reference record. |
| Function → external library reference | `Extracted_References.csv` `Address` contained in `Function_Address_Ranges.csv` range; `Library Program Name` joins `External_Libraries.csv` `Name`; `Library Label`/`Library Address` are targets. Captured in `Function_Relationships.csv`. | Direct record-level reference evidence with source-function containment | It is an `EXT_LIBRARY_REFERENCE` record; it must not be called a direct call or used to build a call graph without explicit call evidence. 118 reference records have no containing function range and have `UNRESOLVED` status. |
| Function → external-library target function | `Extracted_References.csv` `Library Address` compared with `Function_Index.csv` addresses/ranges. None matched program entries or ranges. | Not established as a main-program function | `Target Function Address` is blank and `Target Match Status` is `external-library`; library targets are not `Function_Index.csv` records. |
| Function → relocation record | Test relocation `Address` numerically against function ranges. 1,049 of 2,304 lie within a range; 2 equal an entry point. | Location correlation only | Relocations contain no populated symbol/value target fields; containment does not establish a call, data target, or other relationship. |
| Global data ↔ string | Exact `Address` match between `Global_Data_Candidates.csv` and `Extracted_Strings.csv`; all 371 string addresses appear in the candidate data table. | Direct exact-address correlation | Same address and data record; candidate global status still applies. |
| Global data ↔ global symbol | Exact `Address` match between `Global_Data_Candidates.csv` and `Global_Symbol_Correlation.csv`; 30 addresses have matching records; `Matching Symbols JSON` / `Matching Defined Data JSON` embed the counterpart metadata; `Globals_Extraction.json` `address_correlations` contains counts. | Direct exact-address correlation | Not proof of semantic variable identity; duplicate symbol addresses must be preserved. |
| External library reference → library table | Exact `Library Program Name` = `External_Libraries.csv` `Name`; all 391 names are present in the four-row table. | Direct name match | `Path` is empty in the library table. |
| Relocation / reference / extracted record → XML source | `XML Start Line` / `XML End Line` physical lines in `ROGUESPEAR.xml`, and `XML Start Line` in `Function_Address_Ranges.csv` / `Function_Index.csv`. | Direct source trace | Use line numbers as evidence locations; exact XML attribute copies are in `Attributes JSON`. |

### Evidence distinctions to preserve

- **Direct relationship from a record:** the source record identifies the source address/location and the target label/address (currently the external-library reference rows).
- **Address correlation:** two datasets share an exact address (global data ↔ symbol, global data ↔ string, symbol location inside a function range). This is not automatically a semantic reference.
- **Potential relationship:** textual type-name or symbol-name resemblance, or an instruction/data address that only shares a region; do not promote to confirmed fact without explicit evidence.
- **Unresolved relationship:** a record exists but the source function or target cannot be determined; preserve it with an explicit status rather than dropping it.

---

## D. Search instructions

These recipes use only Python's standard library and the existing files in the project root. They use the actual column names in the catalogued CSVs. Run them from the project root:

```python
import csv, json

def load_csv(relative_path):
    with open(relative_path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))

def norm_addr(value):
    value = value.strip().lower()
    return value[2:] if value.startswith("0x") else value
```

### 1. Find a function by address

```python
target = "0x004055b0"
functions = load_csv("Analysis/Function_Index.csv")
matches = [row for row in functions if row["Function Address"].lower() == target.lower()]
print(matches)
```

To accept either `0x004055b0` or `004055b0`, compare `norm_addr(row["Function Address"]) == norm_addr(target)` and/or compare `row["XML Entry Point"]` with the normalized 8-hex string.

### 2. Find a function's address ranges

```python
target = "0x004055b0"
ranges = load_csv("Analysis/Function_Address_Ranges.csv")
function_ranges = sorted(
    (row for row in ranges if row["Function Address"].lower() == target.lower()),
    key=lambda row: int(row["Range Index"]),
)
print(function_ranges)
```

To resolve which function contains an arbitrary instruction address:

```python
source_address = "0040e010"
source_int = int(norm_addr(source_address), 16)
hits = []
for row in ranges:
    start = int(row["Range Start"], 16)
    end = int(row["Range End"], 16)
    if start <= source_int <= end:
        hits.append(row["Function Address"])
print(sorted(set(hits)))   # keep all hits if multiple functions ever match
```

### 3. Find a datatype by name

```python
datatypes = load_csv("Analysis/DataTypes.csv")
name = "_CONTEXT"
matches = [
    row for row in datatypes
    if row["Name"].lower() == name.lower()
]
print(matches)
```

Names can occur in more than one namespace or record type (`FARPROC`, `WNDPROC`); inspect `Record Type` and `Namespace` before selecting a record, or match all three columns.

### 4. Find structure members

```python
components = load_csv("Analysis/DataType_Components.csv")
members = [
    (row["Component Index"], json.loads(row["Attributes JSON"]))
    for row in components
    if row["Parent Record Type"] == "STRUCTURE"
    and row["Parent Name"] == "_CONTEXT"
    and row["Parent Namespace"] == "/excpt.h"
    and row["Component Type"] == "MEMBER"
]
members.sort(key=lambda item: int(item[0]))
print(members)
```

`Attributes JSON` contains the member's `NAME`, `DATATYPE`, `DATATYPE_NAMESPACE`, `OFFSET`, and `SIZE` where exported. Use `Component Type` to select `MEMBER`, `ENUM_ENTRY`, `PARAMETER`, `RETURN_TYPE`, or `REGULAR_CMT` as needed; use `Parent Record Type` and `Parent Namespace` to avoid merging same-named types.

### 5. Find global data by address

```python
globals_data = load_csv("Analysis/Global_Data_Candidates.csv")
address = norm_addr("00417374")
matches = [row for row in globals_data if norm_addr(row["Address"]) == address]
print(matches)
```

For exact-address symbol correlation, use:

```python
symbols = load_csv("Analysis/Global_Symbol_Correlation.csv")
symbol_matches = [row for row in symbols if norm_addr(row["Address"]) == address]
print(symbol_matches)
```

Remember that these are `DEFINED_DATA`/`SYMBOL` candidates, not verified game variables.

### 6. Find a string by address or content

```python
strings = load_csv("Analysis/Extracted_Strings.csv")

address = norm_addr("0042f034")
by_address = [row for row in strings if norm_addr(row["Address"]) == address]

needle = "LC_TIME"
by_content = [row for row in strings if needle in row["Decoded Text"]]
print(by_address, by_content)
```

For case-insensitive content search, compare `needle.lower()` with `row["Decoded Text"].lower()`. Check `Encoding` before interpreting a row; one record is `utf-16le`.

### 7. Find references originating from a particular address

```python
references = load_csv("Analysis/Extracted_References.csv")
source_address = norm_addr("0040e010")
refs_from_address = [
    row for row in references
    if norm_addr(row["Address"]) == source_address
]
print(refs_from_address)
```

For an address that is inside a function, use the containment recipe above first to get the function address, then find all references in that function through `Function_Relationships.csv`:

```python
relationships = load_csv("Analysis/Function_Relationships.csv")
function_refs = [
    row for row in relationships
    if row["Source Function Address"].lower() == "0x0040e000"
]
print(function_refs)
```

Unresolved references are rows with blank `Source Function Address` and `Confidence or Evidence Status` equal to `UNRESOLVED`.

### 8. Find external library references

```python
references = load_csv("Analysis/Extracted_References.csv")
library = "KERNEL32.DLL"
by_library = [
    row for row in references
    if row["Library Program Name"] == library
]
by_label = [
    row for row in references
    if row["Library Label"] == "CreateFileMappingA"
]
print(by_library[:2], by_label)
```

To locate the library table name itself:

```python
libraries = load_csv("Analysis/External_Libraries.csv")
print([row for row in libraries if row["Name"] == "KERNEL32.DLL"])
```

### 9. Find relocations

```python
relocations = load_csv("Analysis/Relocations.csv")
relocation_address = norm_addr("00401008")
at_address = [
    row for row in relocations
    if norm_addr(row["Address"]) == relocation_address
]
print(at_address)

# All relocation records whose location lies inside one function's ranges
target = "0x0040e000"
function_ranges = [
    row for row in ranges
    if row["Function Address"].lower() == target.lower()
]
inside = []
for rel in relocations:
    value = int(norm_addr(rel["Address"]), 16)
    if any(
        int(rng["Range Start"], 16) <= value <= int(rng["Range End"], 16)
        for rng in function_ranges
    ):
        inside.append(rel)
print(inside[:5])
```

Relocation lookup by `Address` can return more than one row (two addresses have duplicate relocation records); use `XML Start Line` when a unique record is needed. Range containment is location correlation only, as noted in section C.

### 10. Filter unresolved function relationships

```python
relationships = load_csv("Analysis/Function_Relationships.csv")
unresolved = [
    row for row in relationships
    if row["Confidence or Evidence Status"] == "UNRESOLVED"
]
observed = [
    row for row in relationships
    if row["Confidence or Evidence Status"] == "OBSERVED"
]
print(len(unresolved), len(observed))
```

---

## E. Limitations

- **Ghidra exports are not source code or ground truth.** `ROGUESPEAR.c` is decompiler output, and the XML/CSV datatype and symbol records are Ghidra export material. Presence in these files does not prove original source structure, calling conventions, or runtime behavior.
- **Global data candidates are not verified game variables.** Exact-address `DEFINED_DATA`/`SYMBOL` correlations (`30` shared addresses) are candidate correlations only; symbols can be duplicated at one address and names cannot be assumed to carry game semantics.
- **No function-to-function, function-to-global, or function-to-string reference dataset exists in the supplied extraction.** `Extracted_References.csv` contains only 391 `EXT_LIBRARY_REFERENCE` records; there are no ordinary memory-reference records, operand target addresses, or call records in the extracted Analysis datasets. This prevents trustworthy construction of a call graph or memory-dependency graph. Do not infer a call merely because a function or relocation address falls in another function's range.
- **External-library targets are not main-program functions.** None of the 391 `Library Address` values equals or falls within an indexed function entry or range. `Target Function Address` is therefore empty and `Target Match Status` is `external-library`. The reference records demonstrate an extracted reference instruction location and library label/address, not runtime call semantics.
- **118 external-library references have unresolved source functions.** Their addresses lie outside every indexed function range (mostly in the `0x0043...` region plus one other address); they are preserved in `Function_Relationships.csv` with blank source-function fields and `UNRESOLVED` status. The data do not explain why they lack containing ranges.
- **Relocation data lack targets.** `Relocations.csv` has empty `Status`, `Value`, `Bytes`, and `Symbol Name` on all rows; two addresses have duplicate relocation records with different `Type` values. Only location containment can be computed, not a target relationship.
- **Missing optional metadata:** Many reference columns (`Target Address`, `Base Address`, `Primary`, `Stack Pointer Offset`, `Frame Pointer Offset`, `Library Ordinal`, `Equate Name`, `Equate Value`, `Text`) are empty for all 391 rows; external-library `Path` is empty; `Global_Data_Candidates.Child Metadata JSON` is empty on all rows; `DataTypes.Variable Length` is empty; `Global_Symbol_Correlation.Mangled` is empty.
- **XML-only functions lack C provenance.** The canonical index has 20 `xml-only` records (4 non-library, 16 library) with empty C signature and C line fields. Their inclusion preserves the XML record; it does not supply missing C evidence.
- **Extraction scope limitations:** Datatypes include Ghidra/Windows definitions as exported, not all possible types; string extraction is limited to string-like `DEFINED_DATA` and the mapped backing bytes; global records are limited to `DEFINED_DATA` and `SYMBOL` records present in the XML.
- **Line-number context:** `XML_Inspection.json` reports 10,517 total `ADDRESS_RANGE` elements, including 9 under `FRAGMENT`; `Function_Address_Ranges.csv` intentionally contains only the 10,508 under `FUNCTION`. Do not substitute total element counts for function-owned counts.
- **Historical metadata and reports:** Several JSON `source.path` values and the T-002 inventory reports use an older project path spelling with a space; source SHA-256 values match the current authoritative XML where checked. The T-002 reports' 56-function preliminary count is superseded by the canonical 374-record function index.
- **Placeholder files:** `Globals.csv` and `Strings.csv` are incomplete older illustrative candidates containing literal ellipsis rows; they must not be used as extracted evidence.
- **Schema validation environment:** No Python JSON Schema validator library was installed during this phase; the schema was JSON-syntax checked and structurally checked, but full Draft 2020-12 meta-schema validation was not available without installing packages (which was prohibited).
- **No reconstruction was performed.** These reference datasets and relationship records support navigation and evidence gathering only; they do not assert behavioral equivalence or authorize reconstruction.
