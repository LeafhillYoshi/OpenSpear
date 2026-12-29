# Function Analysis Record: `<FUNCTION IDENTIFIER>`

> **Status:** BLANK TEMPLATE — reuse for one function per analysis task. Do not treat any field as filled unless evidence is recorded in this file.
>
> **Machine-readable companion:** `Analysis/Function_Analysis_Record.schema.json` (JSON Schema Draft 2020-12, schema version `1.0.0`).
>
> **Evidence rule:** Every significant claim must identify the source file and a relevant address, line range, or dataset record identifier. Do not replace missing evidence with assumption. If information is unavailable, write the applicable status and explain what is missing.

## Status vocabulary

Use these statuses explicitly on every claim, dependency, relationship, hypothesis, and unresolved item:

| Status | Meaning |
|---|---|
| `OBSERVED` | Directly supported by named evidence (an exported record, instruction/line, or reproducible observation). Include the evidence reference. |
| `INFERRED` | A conclusion derived from stated evidence and reasoning. State the reasoning and do not present it as a direct observation. |
| `HYPOTHESIS` | A proposed explanation not yet established. Keep it in section 14 and separate it from observations. |
| `UNKNOWN` | The information is currently unknown or contradicts available evidence; state the blocker. |
| `NOT INVESTIGATED` | The question was not checked in this analysis. Do not present this as absence of the feature. |

## Evidence reference format

For each evidence item, record at least:

- **Source file:** exact path, for example `Analysis/Function_Index.csv`, `Analysis/Function_Address_Ranges.csv`, `Analysis/Extracted_References.csv`, `Analysis/DataTypes.csv`, `GhidraExport/ROGUESPEAR.c`, `GhidraExport/ROGUESPEAR.xml`, or `GhidraExport/ROGUESPEAR.txt` if inspected.
- **Location:** XML line number or line range, C line number or line range, dataset address, record identifier/composite key, or source instruction address.
- **Relevant content / excerpt:** the field values or text actually relied on, without inventing missing attributes.
- **Evidence status:** `OBSERVED`, `INFERRED`, `HYPOTHESIS`, `UNKNOWN`, or `NOT INVESTIGATED` as applicable.

## Schema field mapping

The companion schema `Analysis/Function_Analysis_Record.schema.json` uses top-level properties corresponding to this template: `function_identity` and `source_provenance` (section 1); `entry_point` and `address_ranges` (section 2); `c_signature` (section 3); `parameters` and `return_type` (section 4); `observed_behaviour` (section 5); `control_flow` (section 6); `global_data_dependencies` (section 7); `strings_and_constants` (section 8); `datatype_dependencies` (section 9); `external_library_references` (section 10); `relationships` (section 11); `supporting_evidence` (section 12); `contradictory_evidence` (section 13); `hypotheses` (section 14); `unresolved_questions` (section 15); `test_cases`, `reconstruction_status`, and `validation_status` (section 16); plus top-level `schema_version`.

---

## 1. Function identity and provenance

| Field | Value | Status | Evidence reference |
|---|---|---|---|
| Canonical function address (`0x` + 8 lowercase hex) | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; ADDRESS/LINE/KEY>` |
| Function name / symbol | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; ADDRESS/LINE/KEY>` |
| XML name | `<UNKNOWN>` | `NOT INVESTIGATED` | `Analysis/Function_Index.csv; Function Address = <...>` |
| Match status (`matched`, `xml-only`, `c-only`, `unmatched`, `unknown`) | `<UNKNOWN>` | `NOT INVESTIGATED` | `Analysis/Function_Index.csv; Function Address = <...>` |
| Library function (`yes` / `no` / `unknown`) | `<UNKNOWN>` | `NOT INVESTIGATED` | `Analysis/Function_Index.csv; Library Function = <...>` |
| Ghidra export source file(s) and hashes | `<UNKNOWN>` | `NOT INVESTIGATED` | `<GhidraExport file; SHA-256>` |
| Analysis dataset provenance | `<UNKNOWN>` | `NOT INVESTIGATED` | `<Analysis file; record key/line>` |
| Additional provenance notes | `<NONE RECORDED>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

## 2. Entry point and address ranges

- XML entry point: `<UNKNOWN>` (status: `<STATUS>`; evidence: `<SOURCE_FILE; LINE/KEY>`)
- Range summary: `<NOT INVESTIGATED>`

| Range Index | Range Start | Range End | XML Source Line | Status | Evidence reference |
|---:|---|---|---:|---|---|
| `<n>` | `<0x...>` | `<0x...>` | `<line or UNKNOWN>` | `<STATUS>` | `<SOURCE_FILE; LOCATION>` |

- Range membership / ambiguity notes: `<NONE RECORDED>` (status: `<STATUS>`)
- If an address maps to multiple functions, list every match and preserve the ambiguity: `<NOT INVESTIGATED>`

## 3. C signature and source location

| Field | Value | Status | Evidence reference |
|---|---|---|---|
| C signature | `<UNKNOWN>` | `NOT INVESTIGATED` | `<GhidraExport/ROGUESPEAR.c; lines>` or `Analysis/Function_Index.csv; C Signature` |
| C start line | `<UNKNOWN / ABSENT>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LINE>` |
| C end line | `<UNKNOWN / ABSENT>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LINE>` |
| C body start line | `<UNKNOWN / ABSENT>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LINE>` |
| C body end line | `<UNKNOWN / ABSENT>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LINE>` |
| C parse status (if present) | `<UNKNOWN>` | `NOT INVESTIGATED` | `Analysis/Function_Index_candidate.csv; Parse Status` |
| XML source line | `<UNKNOWN>` | `NOT INVESTIGATED` | `GhidraExport/ROGUESPEAR.xml; FUNCTION start tag` |

- Source-location notes (XML-only or C-only status must be stated without inventing missing provenance): `<NONE RECORDED>`

## 4. Parameters and return type

### Parameters

| Ordinal | Name | Data type | Data type namespace | Storage / register / stack offset | Size | Status | Evidence reference |
|---:|---|---|---|---|---|---|---|
| `<n>` | `<UNKNOWN>` | `<UNKNOWN>` | `<UNKNOWN>` | `<UNKNOWN>` | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

- Parameter-count / calling-convention notes: `<NONE RECORDED>` (status: `<STATUS>`)

### Return type

| Field | Value | Status | Evidence reference |
|---|---|---|---|
| Return data type | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |
| Return data type namespace | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |
| Return type size | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |
| Return-type presence in XML (`Has Return Type`) | `<UNKNOWN>` | `NOT INVESTIGATED` | `Analysis/Function_Index.csv; Has Return Type` |

- Signature/type contradictions or uncertainties: `<NONE RECORDED>` (status: `<STATUS>`)

## 5. Observed behaviour

Record only directly supported observations here. Do not place unverified inference or hypotheses in this section.

| ID | Observation | Status | Evidence reference | Notes |
|---|---|---|---|---|
| `OBS-1` | `<Describe observed behaviour only>` | `OBSERVED` | `<SOURCE_FILE; ADDRESS/LINE/KEY>` | `<NONE>` |

- Behaviour not established by direct evidence: `<NONE RECORDED>` (status: `UNKNOWN` / `NOT INVESTIGATED`)

## 6. Control flow and important branches

- Control-flow summary: `<NOT INVESTIGATED>` (status: `<STATUS>`)
- Available control-flow evidence: `<SOURCE_FILE; LOCATION>`

| Branch / block | Location / address | Condition or observed effect | Status | Evidence reference |
|---|---|---|---|---|
| `<B1>` | `<0x... or line range>` | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

- Loops, early returns, exception/error paths, and unresolved control-flow details: `<NONE RECORDED>` (status: `<STATUS>`)
- If no disassembly/control-flow evidence is available, record `UNKNOWN` or `NOT INVESTIGATED` rather than guessing.

## 7. Global data dependencies

| Address | Symbol / name | Data type | Access / dependency type | Status | Evidence reference |
|---|---|---|---|---|---|
| `<0x... or UNKNOWN>` | `<UNKNOWN>` | `<UNKNOWN>` | `<address reference / possible / unknown>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

- Distinguish direct address references from address correlation or name similarity: `<NONE RECORDED>`
- Do not promote a candidate `DEFINED_DATA` or `SYMBOL` correlation into a verified game variable or confirmed dependency without supporting evidence.

## 8. Strings and constants

| Constant / string value | Address | Encoding / type | Status | Evidence reference |
|---|---|---|---|---|
| `<UNKNOWN>` | `<0x... or UNKNOWN>` | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

- Numeric constants, bit masks, offsets, and literal values used by the function: `<NONE RECORDED>`
- For string evidence, preserve the original address, encoding, and raw-bytes/read-status provenance where available (`Analysis/Extracted_Strings.csv`); do not invent undecoded text.

## 9. Datatype dependencies

| Datatype name | Namespace | Kind (`STRUCTURE`, `UNION`, `TYPE_DEF`, `ENUM`, `FUNCTION_DEF`, etc.) | Relationship / usage | Status | Evidence reference |
|---|---|---|---|---|---|
| `<UNKNOWN>` | `<UNKNOWN>` | `<UNKNOWN>` | `<member / parameter / return / cast / other>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

- Datatype dependency notes and unresolved type identities: `<NONE RECORDED>`
- If a type is only suggested by textual similarity, mark it `INFERRED` or `HYPOTHESIS`, not `OBSERVED`.

## 10. External library references

| Source reference address | Library program | Library label | Library address (`LIB_ADDR`) | XML start line | Status | Evidence reference |
|---|---|---|---|---|---|---|
| `<0x...>` | `<UNKNOWN>` | `<UNKNOWN>` | `<UNKNOWN>` | `<line or UNKNOWN>` | `NOT INVESTIGATED` | `Analysis/Extracted_References.csv` / `Analysis/Function_Relationships.csv` |

- Reference-type provenance (`Reference Type`, original `Attributes JSON`): `<NONE RECORDED>`
- If a reference address is outside all indexed function ranges, preserve it as unresolved rather than dropping it or assigning a source function.

## 11. Relationships with other functions

| Relationship type | Target function / symbol | Target function address | Target address / range position | Source reference address | Status | Evidence reference |
|---|---|---|---|---|---|---|
| `<address reference / external-library reference / call / possible / unresolved / other>` | `<UNKNOWN>` | `<0x... or UNKNOWN>` | `<entry point / inside range not entry point / outside / unknown>` | `<0x...>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

- Relationship notes:
  - Do not label an ordinary memory reference as a `call`; explicit call evidence is required.
  - Match target functions by exact entry-point address where claiming a target function; if a target falls inside another function's range but does not equal its entry point, record that distinction explicitly.
  - Preserve ambiguous and unresolved relationships rather than discarding them.
- Relationship gaps / unresolved items: `<NONE RECORDED>`

## 12. Supporting evidence

List the evidence relied on by claims in this record. Expand as needed.

| Evidence ID | Source file | Source location (address / line range / record key) | Excerpt or field values | Supports |
|---|---|---|---|---|
| `EV-1` | `<SOURCE_FILE>` | `<LOCATION>` | `<EXACT QUOTE OR VALUES>` | `<CLAIM ID / SECTION>` |

## 13. Contradictory evidence

Record evidence that conflicts with current observations, inferences, or hypotheses. Do not omit contradictory evidence because it is inconvenient.

| ID | Conflict description | Evidence reference | Impact on current understanding | Status |
|---|---|---|---|---|
| `CON-1` | `<NONE RECORDED>` | `<SOURCE_FILE; LOCATION>` | `<UNKNOWN>` | `<UNKNOWN>` |

- Contradiction resolution notes: `<NONE RECORDED>` (status: `<STATUS>`)

## 14. Hypotheses (separated from observations)

Record proposed explanations only here; every item is `HYPOTHESIS` until supported by evidence.

| ID | Hypothesis | Rationale | Supporting evidence | Contradictory evidence | Required test / disproof | Status |
|---|---|---|---|---|---|---|
| `HYP-1` | `<Proposed explanation>` | `<Reasoning>` | `<EVIDENCE ID(S) OR NONE>` | `<EVIDENCE ID(S) OR NONE>` | `<What evidence would confirm or refute it>` | `HYPOTHESIS` |

- Promotion rule: a hypothesis may become `INFERRED` or `OBSERVED` only when the new evidence is recorded in this file and the claim is moved/linked to the appropriate section.

## 15. Unresolved questions

| ID | Question / missing information | Why unresolved / evidence needed | Status |
|---|---|---|---|
| `Q-1` | `<UNKNOWN>` | `<Missing source, conflicting evidence, or not checked>` | `UNKNOWN` / `NOT INVESTIGATED` |

## 16. Test cases and validation status

### Reconstruction status (separate from validation status)

| Field | Value | Status | Evidence reference |
|---|---|---|---|
| Reconstruction status (`NOT_STARTED`, `IN_PROGRESS`, `BLOCKED`, `IMPLEMENTED_UNVERIFIED`, `VERIFIED`, `NOT_APPLICABLE`) | `NOT_STARTED` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |
| Reconstruction notes | `<NONE RECORDED>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

### Validation status

| Field | Value | Status | Evidence reference |
|---|---|---|---|
| Validation status (`NOT_VALIDATED`, `NOT_INVESTIGATED`, `PARTIAL`, `VALIDATED`, `FAILED`, `BLOCKED`, `NOT_APPLICABLE`) | `NOT_VALIDATED` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |
| Validation method / comparison source | `<UNKNOWN>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |
| Validation notes / unresolved discrepancies | `<NONE RECORDED>` | `NOT INVESTIGATED` | `<SOURCE_FILE; LOCATION>` |

### Test cases

| Test ID | Case / inputs | Expected behaviour | Actual observed result | Result status (`NOT_RUN`, `PASS`, `FAIL`, `BLOCKED`, `UNKNOWN`) | Evidence reference |
|---|---|---|---|---|---|
| `T-1` | `<Describe test inputs and initial state>` | `<Expected return values / side effects>` | `<UNKNOWN>` | `NOT_RUN` | `<SOURCE_FILE; LOCATION>` |

- Boundary/error-path coverage: `<NOT INVESTIGATED>`
- Do not mark a function `VERIFIED` solely because it compiles or passes a limited example; record which behaviour was verified and which remains unverified.
