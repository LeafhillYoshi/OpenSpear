# Function Index Reconciliation

This report documents the canonical function reference index generated from the verified C and XML function datasets for OpenSpear T-004.

## Source files and SHA-256 hashes

| File | SHA-256 | Verification |
|---|---|---|
| `GhidraExport/ROGUESPEAR.c` | `ea67a01d857e21fcb9ff45e08f91d1a597e28d3f46c726b221f24fd448049040` | Matches expected hash |
| `GhidraExport/ROGUESPEAR.xml` | `c60cc84f84168cb8f2ec7185139a423232a37a839140add5250a87694828acde` | Matches expected hash |
| `Analysis/Function_Index_candidate.csv` | `c7082eb7359383511afeb1a9e38d2de5f6d3fd6dde317ff32e5850c46ae9f8bb` | Unchanged input candidate |
| `tools/extract_ghidra_functions.py` | `819544661a693d2016b1b56daa8e71ed4daf4548089d4adfeea35c28b9d84c56` | Used in read-only `--list-all` mode |

## Extraction and matching methodology

- C-side source: `Analysis/Function_Index_candidate.csv`, validated against the existing `tools/extract_ghidra_functions.py` via read-only `--help` and `--list-all` executions. All 354 records matched the extractor exactly by address, symbol, start line, and end line.
- XML-side source: parsed directly from `GhidraExport/ROGUESPEAR.xml` with Python Expat. No intermediate XML files, XML repair, or recovery mode were used. Line numbers are the physical line of each start tag as reported by Expat.
- Function records were matched by normalized address: remove optional `FUN_` prefix, remove optional `0x`, lowercase hexadecimal letters, and preserve all leading zeroes. All normalized addresses are 8 hexadecimal digits.
- `Function Address` in the generated CSVs is the normalized lowercase address with a `0x` prefix. `XML Entry Point`, XML `Range Start`, and XML `Range End` preserve the exact original XML strings.
- `Function_Index.csv` contains one row per unique address in the union of C and XML datasets, sorted by normalized function address. XML-only rows leave C-derived fields empty rather than inventing values.
- `Match Status` values are `matched`, `xml-only`, or potentially `c-only`; no `c-only` row exists in this dataset.
- `Has Return Type`, `Has Typeinfo Comment`, and `Has Stack Frame` use `yes`/`no`.
- `Stack Variable Count` counts nested `STACK_VAR` elements inside each function’s `STACK_FRAME`; it is distinct from `Has Stack Frame`.
- `Register Variable Count` counts direct `REGISTER_VAR` children of each `FUNCTION` record.
- `Function_Address_Ranges.csv` contains one row per direct-child `ADDRESS_RANGE` element of an XML `FUNCTION`, sorted by function address and then 1-based range index. Every range is associated with its parent by function address and function name.

## Record, uniqueness, and classification counts

| Metric | Count |
|---|---:|
| C function records | 354 |
| Unique C function addresses | 354 |
| XML FUNCTION records | 374 |
| Unique XML ENTRY_POINT addresses | 374 |
| Union address records in `Function_Index.csv` | 374 |
| Matched C functions | 354 |
| C-only records | 0 |
| XML-only records | 20 |
| XML-only non-library records (`LIBRARY_FUNCTION=n`) | 4 |
| XML-only library records (`LIBRARY_FUNCTION=y`) | 16 |
| XML `LIBRARY_FUNCTION=n` records | 358 |
| XML `LIBRARY_FUNCTION=y` records | 16 |
| Duplicate C addresses | 0 |
| Duplicate XML addresses | 0 |
| Matched-name discrepancies | 0 |
| XML `ADDRESS_RANGE` elements | 10508 |
| XML FUNCTION records with at least one `ADDRESS_RANGE` | 374 |
| XML `RETURN_TYPE` present | 240 |
| XML `TYPEINFO_CMT` present | 372 |
| XML `STACK_FRAME` present | 374 |
| XML FUNCTION records with `REGISTER_VAR` | 8 |
| XML `REGISTER_VAR` elements | 15 |
| XML FUNCTION records with `STACK_VAR` | 343 |
| XML `STACK_VAR` elements | 1246 |

### Comparison A: C addresses vs all XML FUNCTION addresses

| Metric | Value |
|---|---:|
| Unique C addresses | 354 |
| Unique XML addresses | 374 |
| Exact matches | 354 |
| C-only | 0 |
| XML-only | 20 (16 `y`, 4 `n`) |
| Duplicate records | 0 |
| Ambiguous matches | 0 |
| Invariant: matches + C-only = unique C | 354 + 0 = 354 (pass) |
| Invariant: matches + XML-only = unique XML | 354 + 20 = 374 (pass) |

### Comparison B: C addresses vs non-library XML FUNCTION addresses

| Metric | Value |
|---|---:|
| Unique C addresses | 354 |
| Unique XML addresses (`LIBRARY_FUNCTION=n`) | 358 |
| Exact matches | 354 |
| C-only | 0 |
| XML-only | 4 (all `n`) |
| Duplicate records | 0 |
| Ambiguous matches | 0 |
| Library `y` records included | 0 |
| Invariant: matches + C-only = unique C | 354 + 0 = 354 (pass) |
| Invariant: matches + XML-only = unique XML | 354 + 4 = 358 (pass) |

## Unmatched addresses and names

There are no C-only addresses. The 20 XML-only records are listed below. Their absence from the C candidate index is recorded only as an unresolved data fact; no cause is inferred.

### XML-only non-library records (`LIBRARY_FUNCTION=n`): 4

| Function Address / XML Entry Point | XML Name | Library Function | XML Source Line | Address Range Count |
|---|---|---|---:|---:|
| `00408500` | `FUN_00408500` | `n` | 18547 | 3 |
| `0040d6a0` | `FUN_0040d6a0` | `n` | 18570 | 7 |
| `0041ab90` | `entry` | `n` | 24768 | 2 |
| `00422b50` | `KERNEL32.DLL::RtlUnwind` | `n` | 25930 | 1 |

### XML-only library records (`LIBRARY_FUNCTION=y`): 16

| Function Address / XML Entry Point | XML Name | Library Function | XML Source Line | Address Range Count |
|---|---|---|---:|---:|
| `00418f70` | `_strncpy` | `y` | 24457 | 1 |
| `00419780` | `_strrchr` | `y` | 24559 | 1 |
| `004197c0` | `_strchr` | `y` | 24572 | 2 |
| `00419b70` | `__exit` | `y` | 24598 | 1 |
| `00419c90` | `_strncmp` | `y` | 24637 | 1 |
| `0041ad40` | `__amsg_exit` | `y` | 24783 | 1 |
| `0041ad70` | `_strlen` | `y` | 24795 | 1 |
| `0041adf0` | `_strstr` | `y` | 24807 | 1 |
| `0041b1b0` | `_memset` | `y` | 24850 | 1 |
| `0041b208` | `__global_unwind2` | `y` | 24864 | 1 |
| `0041b24a` | `__local_unwind2` | `y` | 24875 | 1 |
| `0041dbf0` | `__isindst` | `y` | 25265 | 1 |
| `00420da0` | `_strcspn` | `y` | 25594 | 1 |
| `00420de0` | `_strpbrk` | `y` | 25607 | 1 |
| `00420fa0` | `__aulldiv` | `y` | 25653 | 1 |
| `00421010` | `__aullrem` | `y` | 25668 | 1 |

## Known-function verification

| Function | C address | C source lines | Body lines | XML source line | XML entry point | XML range count | Match |
|---|---|---|---|---:|---|---:|---|
| `FUN_004055b0` | `0x004055b0` | 1045-1053 | 1047-1053 | 18540 | `004055b0` | 1 | `matched` |
| `FUN_0042dec0` | `0x0042dec0` | 15216-15251 | 15218-15251 | 32039 | `0042dec0` | 394 | `matched` |
| `FUN_0042e913` | `0x0042e913` | 15255-15267 | 15257-15267 | 32442 | `0042e913` | 1 | `matched` |

- **`FUN_004055b0`**: C line 1045 is `void __fastcall FUN_004055b0(undefined4 param_1,int param_2)`; C line 1053 is `}`. XML name is `FUN_004055b0`, `LIBRARY_FUNCTION=n`, and its `ADDRESS_RANGE` elements are `004055b0-004055b7`.
- **`FUN_0042dec0`**: C line 15216 is `uint __cdecl FUN_0042dec0(int *param_1)`; C line 15251 is `}`. XML name is `FUN_0042dec0`, `LIBRARY_FUNCTION=n`, and its `ADDRESS_RANGE` elements are 394 entries, first `0042dec0-0042ded7` and last `0042e909-0042e912`.
- **`FUN_0042e913`**: C line 15255 is `uint FUN_0042e913(void)`; C line 15267 is `}`. XML name is `FUN_0042e913`, `LIBRARY_FUNCTION=n`, and its `ADDRESS_RANGE` elements are `0042e913-0042e97a`.

`FUN_004055b0` is confirmed as the first function record in the C candidate index (data row 1, CSV logical record 2).

## Generated outputs

- `Analysis/Function_Index.csv`: 374 logical data records plus header, sorted by `Function Address`.
- `Analysis/Function_Address_Ranges.csv`: 10,508 logical data records plus header, one per XML `ADDRESS_RANGE` element.
- `Analysis/Function_Index_Reconciliation.md`: this report.

## Limitations and unresolved information

- This is an address-level function reference index, not a behavioral-equivalence or function-reconstruction result.
- The 20 XML-only FUNCTION records are preserved without speculation about why they lack corresponding entries in the C candidate index.
- C-side records were verified against the existing extraction tool’s read-only output; the C source itself was not re-decompiled or independently re-extracted by a second tool.
- `Analysis/XML_Inspection.json` was not used as evidence; the original XML was parsed directly.
- XML source line numbers refer to the line containing the element start tag in `GhidraExport/ROGUESPEAR.xml`.
- No duplicate addresses or ambiguous address-to-record matches were found; no records were discarded.
