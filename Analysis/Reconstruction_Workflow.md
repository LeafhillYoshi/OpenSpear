# OpenSpear Reconstruction Workflow

This document defines the repeatable, evidence-driven workflow for reconstructing one Rogue Spear function at a time. It is an operating procedure for future authorized reconstruction tasks; it does not itself authorize Ghidra access, source edits, reconstruction, or a change to any function's status.

## Authority and repository notes

Follow instructions in this order:

1. The user's explicit authorization for the current task.
2. `AGENTS.md`.
3. `Docs/TASKS.md` and `Docs/NOTES.md` for task tracking and findings.
4. `Analysis/Reference_Index.md` and the existing reference datasets.
5. This workflow.

Current repository facts affecting execution:

- The tracking files currently exist as `Docs/TASKS.md` and `Docs/NOTES.md`. The T-006 instructions refer to `TASK.md` and `NOTES.md`; this workflow uses the existing files under `Docs/`. Do not create duplicate root-level tracking files without explicit authorization.
- `src/` is currently empty. `src/stubs.h`, `CMakeLists.txt`, and a configured `build/` directory do not yet exist. They are prerequisites for compilation and must be provided or created only under an authorized setup/reconstruction task.
- `AGENTS.md` defines the main evidence, Ghidra-boundary, scope, verification, and Git restrictions. It does not currently spell out the three-strike rule, the Ghidra rename/verification prerequisite, the `STUB`/`WIP`/`VERIFIED` provenance statuses, or the C++17/CMake build commands. Those are binding requirements of T-006 and are incorporated here; reconcile this document with `AGENTS.md` if the project owner later edits `AGENTS.md`.
- `AGENTS.md` prohibits AI agents from creating Git commits or pushing changes and restricts Git operations that can commit or push. T-006 leaves staging and commits under human control. No conflicting Git instruction was found in the current repository.

## Status quick reference

| Context | Allowed values | Where recorded |
|---|---|---|
| Provenance header | `STUB`, `WIP`, `VERIFIED` | Comment immediately above every reconstructed or placeholder function in source/header files |
| Investigation/tracking status | `NOT STARTED`, `IN PROGRESS`, `BLOCKED`, `COMPLETE`, `INCOMPLETE` | `Docs/TASKS.md` |
| Analysis reconstruction status | `NOT_STARTED`, `IN_PROGRESS`, `BLOCKED`, `IMPLEMENTED_UNVERIFIED`, `VERIFIED`, `NOT_APPLICABLE` | Section 16 of the function analysis record / schema `reconstruction_status` |
| Analysis validation status | `NOT_VALIDATED`, `NOT_INVESTIGATED`, `PARTIAL`, `VALIDATED`, `FAILED`, `BLOCKED`, `NOT_APPLICABLE` | Section 16 of the function analysis record / schema `validation_status` |
| Evidence/claim status | `OBSERVED`, `INFERRED`, `HYPOTHESIS`, `UNKNOWN`, `NOT INVESTIGATED` | Analysis record; schema uses `NOT_INVESTIGATED` with an underscore for the same token |

`BLOCKED` is an investigation/tracking state, never a provenance-header status. A source file must use only one of `STUB`, `WIP`, or `VERIFIED` in its `STATUS:` header.

---

## 1. Pre-reconstruction preparation

This stage determines whether a function is eligible for a reconstruction task and establishes its identity, provenance, known dependencies, and open questions. No source implementation begins in this stage.

### Inputs

- The authorized function address or identifier from the current task.
- `Analysis/Reference_Index.md`.
- `Analysis/Function_Index.csv`.
- `Analysis/Function_Address_Ranges.csv`.
- `Analysis/Function_Relationships.csv`, where relevant.
- Any existing function analysis record under `Analysis/` (for example, a file created from `Analysis/Function_Analysis_Record_Template.md`).
- `Analysis/Extracted_References.csv`, `Analysis/External_Libraries.csv`, `Analysis/Global_Data_Candidates.csv`, `Analysis/Global_Symbol_Correlation.csv`, `Analysis/Extracted_Strings.csv`, `Analysis/DataTypes.csv`, `Analysis/DataType_Components.csv`, and their companion JSON files, as applicable.
- `GhidraExport/ROGUESPEAR.xml`, `GhidraExport/ROGUESPEAR.c`, and `GhidraExport/ROGUESPEAR.txt` as read-only reference exports.

### Required actions

1. **Locate the function in `Analysis/Function_Index.csv`.**
   - Match the canonical `Function Address` exactly (format `0x` followed by eight lowercase hexadecimal digits).
   - Record `Function Symbol`, `XML Name`, `XML Entry Point`, `C Signature`, C line fields, `XML Source Line`, `Library Function`, `Match Status`, `Address Range Count`, and return/stack metadata that is present.
   - Note whether the function is `matched`, `xml-only`, `c-only`, `unmatched`, or unknown. Do not invent a missing C symbol, signature, or source line.
   - If the function is not uniquely locatable in the index, stop and record the ambiguity.

2. **Check its address ranges in `Analysis/Function_Address_Ranges.csv`.**
   - Retrieve every row with the same `Function Address`, preserving `Range Index`, `Range Start`, `Range End`, and `XML Source Line`.
   - Treat ranges as inclusive. Check that each range has start <= end and list all ranges rather than collapsing a fragmented function to a single range.
   - Check whether ranges overlap another function's ranges. If an address maps to multiple functions, preserve every match and classify the ambiguity; do not choose one silently.

3. **Review any existing analysis record.**
   - Read the entire existing record before editing or extending it.
   - Preserve prior evidence, statuses, contradictions, hypotheses, unresolved questions, and test results. Do not overwrite earlier conclusions without recording the reason.
   - Verify that the record's address and ranges still match the canonical datasets.

4. **Identify callers and callees only where evidence supports them.**
   - Start with `Analysis/Function_Relationships.csv` and `Analysis/Extracted_References.csv`, noting that the current extracted reference dataset contains only `EXT_LIBRARY_REFERENCE` records and does not provide a function-to-function call graph.
   - An address reference, relocation, symbol mention, or nearby instruction is not proof of a call. A direct call requires explicit call-instruction/control-flow evidence, such as an authorized assembly inspection or documented decompiler/export evidence.
   - A caller must reference the function's exact entry-point address through a call or equally direct control-flow transfer. If a target lies inside a function's range but is not its entry point, record that position explicitly and do not label it a call to the function entry point.
   - Candidate callers/callees remain candidates until evidence is sufficient. Preserve unresolved references rather than dropping them.

5. **Identify global data, strings, constants, datatypes, and external references.**
   - Global data: check `Global_Data_Candidates.csv`, `Global_Symbol_Correlation.csv`, `Globals_Extraction.json`, and relevant relocation/export evidence. Address correlation is not proof of semantic variable identity; candidate correlations remain candidate dependencies.
   - Strings and constants: check `Extracted_Strings.csv` and `Strings_Extraction.json`, preserving original address, encoding, and raw-byte/read-status provenance. Verify constant values from instructions/exported code; do not invent undecoded text.
   - Datatypes: check `DataTypes.csv`, `DataType_Components.csv`, and `DataTypes.json` for names, namespaces, kinds, members, parameters, and return types. A name similarity is not proof that a function uses a type.
   - External references: check `Extracted_References.csv`, `External_Libraries.csv`, and `Function_Relationships.csv` for reference type, source address, library name, label, library address, XML lines, and unresolved status.
   - The older `Analysis/Globals.csv` and `Analysis/Strings.csv` are incomplete placeholder candidates and must not be treated as authoritative evidence.
   - Record every dependency's classification (see below), evidence reference, and missing information.

6. **Identify unresolved dependencies.**
   - List every dependency that cannot be confirmed from available evidence, including missing target, unknown library, missing type layout, ambiguous range membership, unknown calling convention, or absent Ghidra inspection.
   - State what information is missing and what evidence or authorization would resolve it. A failed inspection is not evidence that a feature is absent.

7. **Determine leaf-first suitability.**
   - A function is a candidate for leaf-first reconstruction only when its required direct callees are already implemented or can be represented by typed declarations in `src/stubs.h`, and when no unresolved critical dependency prevents understanding its behaviour.
   - Record the dependency order: leaves and external-library boundaries first, callers after their direct callees are implemented or stubbed.
   - If the function is not suitable as a leaf, mark it as deferred/blocked for later investigation rather than starting speculative implementation.

### Dependency classification

Every dependency must be assigned one of these categories in the analysis record:

| Classification | Meaning | Minimum handling |
|---|---|---|
| **Verified dependency** | Directly supported by traceable evidence (for example, a confirmed call instruction, confirmed data access, confirmed type layout, or confirmed external import). | Record exact source file, address/line/record key, evidence excerpt, and status `OBSERVED` or `INFERRED` with evidence. |
| **Candidate dependency** | Suggested by address correlation, symbol name, type-name similarity, relocation location, or incomplete export evidence, but not established as a real dependency. | Record as `INFERRED` or `HYPOTHESIS` with rationale; do not treat as confirmed. |
| **Unresolved dependency** | Target, type, signature, layout, or behaviour cannot be determined from current evidence, or available evidence conflicts. | Record `UNKNOWN`/`NOT INVESTIGATED` as applicable, state the missing evidence, and list it in unresolved questions. |
| **External library dependency** | Reference to a library in `External_Libraries.csv` / `Extracted_References.csv`, with original library label and `LIB_ADDR` preserved. | Distinguish a library reference from an actual library call unless call evidence is present; record library name, label, library address, source reference address, and attribution status. |
| **Unknown relationship** | A relationship cannot be classified because source/target ownership or reference semantics are unresolved. | Preserve the record and its ambiguity; do not invent a caller, callee, global, or type. |

### Evidence requirements

- Use exact source references: source file, address/XML or C line/range/record key, and the relevant value or excerpt.
- Use `OBSERVED` only for directly supported facts. Use `INFERRED` only with stated reasoning and evidence. Keep proposals as `HYPOTHESIS`; use `UNKNOWN` and `NOT INVESTIGATED` for unavailable or unchecked information.
- Record the Ghidra export hashes and dataset provenance in section 1 of the analysis record. Verify that referenced exports match the provenance recorded in `Analysis/Reference_Index.md`.
- Preserve contradictory evidence and do not omit it because it conflicts with an expected result.

### Completion criteria

The following are all satisfied before proceeding:

- The function has a unique, documented canonical identity in `Function_Index.csv` (or an explicit ambiguity/blocker is recorded).
- All address ranges are documented from `Function_Address_Ranges.csv`, including fragmentation and ambiguity notes.
- Provenance is documented for the Ghidra export(s) and analysis datasets used.
- Existing analysis records have been reviewed and preserved.
- Dependencies are classified as verified, candidate, unresolved, external-library, or unknown relationships.
- Global data, strings/constants, datatypes, and external references have been investigated to the extent supported by existing evidence.
- An explicit list of unresolved questions and missing information exists.
- Leaf-first suitability and a proposed implementation order are decided.

### Stopping conditions

Stop before implementation if:

- the function cannot be uniquely identified or its ranges are materially ambiguous;
- required source exports or provenance cannot be verified;
- a critical dependency, calling convention, type layout, or expected behaviour remains unknown;
- source evidence is contradictory in a way that prevents a defensible analysis;
- a required Ghidra inspection is not authorized;
- the task would require modifying files outside the authorized scope; or
- the function cannot safely be treated as leaf-first.

Document the blocker in the analysis record and, if work cannot continue, mark the tracking state `BLOCKED` in `Docs/TASKS.md` and record the address and reason in `Docs/NOTES.md`.

---

## 2. Dependency investigation

Dependency investigation is a repeatable evidence-gathering procedure. Start with the existing `Analysis/` datasets, then identify precisely what cannot be answered from those datasets. Do not treat a correlation table as proof of behaviour.

### Starting datasets and their limits

| Investigation target | Starting datasets | Important limitation |
|---|---|---|
| Direct calls / callers / callees | `Function_Relationships.csv`, `Extracted_References.csv`, `GhidraExport/ROGUESPEAR.c`, `GhidraExport/ROGUESPEAR.txt`; authorized Ghidra/assembly inspection | Existing extracted references contain only library references, not a function-to-function call graph. Address matches and relocation locations do not prove calls. |
| Global data | `Global_Data_Candidates.csv`, `Global_Symbol_Correlation.csv`, `Globals_Extraction.json`, `Relocations.csv`, authorized Ghidra/export inspection | Candidate data/symbol correlations are not semantic variable identities. Relocation records have no usable target symbol/value fields in the current extraction. |
| Strings and constants | `Extracted_Strings.csv`, `Strings_Extraction.json`, `GhidraExport/ROGUESPEAR.bytes`, exported C/XML/assembly | Only decoded string records are evidence of text; numeric constants and encoding/usage must be verified from code/instructions. |
| Datatypes and layouts | `DataTypes.csv`, `DataType_Components.csv`, `DataTypes.json`, `GhidraExport/ROGUESPEAR.xml`/`.c`, authorized Ghidra inspection | Names or textual similarity do not prove usage; member offsets, sizes, signedness, and alignment require evidence. |
| External libraries | `External_Libraries.csv`, `Extracted_References.csv`, `Function_Relationships.csv`, `References_Extraction.json` | A library reference is not automatically an executed library call; unresolved references have no indexed source function. |
| Relocations / addresses | `Relocations.csv`, `Function_Address_Ranges.csv` | Location containment is not a target relationship; do not infer a callee or global from relocation location alone. |

### Required investigation procedures

#### 2.1 Direct function calls

- Check for explicit call instructions/control-flow evidence to an exact function entry point, or direct evidence of a call from the function to another entry point.
- For each call, record the call-site address, target entry-point address, target name/symbol if known, calling convention/argument evidence, and source evidence.
- If a target lies inside another function's address range but is not that function's entry point, record it as an interior address and do not mislabel it as a function-entry call.
- Separate confirmed calls from ordinary address references, library references, relocations, and candidate references.
- If assembly/export evidence is ambiguous, record the ambiguity and investigate further; never silently choose an interpretation.

#### 2.2 Potential callers and callees

- Search outward from the function's exact entry point for incoming call sites and from its body for outgoing call sites.
- Classify each candidate as verified, candidate, unresolved, or unknown based on the evidence.
- Do not fabricate a call graph where the existing datasets do not contain call records. If a caller/callee cannot be established without authorized Ghidra inspection, record it as unresolved and identify the missing evidence.

#### 2.3 Global data access

- Identify every direct address reference to global storage, including reads, writes, address formation, pointer arithmetic, and passed addresses.
- Record the address, width, access direction, containing function/range context, candidate symbol/data name, and evidence.
- Distinguish a direct access from an address correlation or name similarity. Do not promote `Global_Data_Candidates.csv` or `Global_Symbol_Correlation.csv` entries to confirmed variables without evidence.
- Record whether global state is read, written, or both, and whether writes are observable side effects.

#### 2.4 Strings and constants

- For strings, preserve original address, encoding/type, raw bytes/read status where available, and the exact literal value. Do not invent missing or undecoded characters.
- Identify numeric constants, bit masks, offsets, loop bounds, sentinels, and format strings from code/instruction evidence.
- Record literal values with their exact width and representation (hex, decimal, signed/unsigned) so implementation preserves them.

#### 2.5 Structure and datatype dependencies

- Record type name, namespace, kind (`STRUCTURE`, `UNION`, `TYPE_DEF`, `ENUM`, `FUNCTION_DEF`, or other), size, layout, member offsets, field widths/signedness, calling-use relationship, and evidence.
- Check whether a type is a parameter, return type, cast, local aggregate, global, or nested member dependency.
- If only a textual similarity named a type, classify it as candidate/`INFERRED` or `HYPOTHESIS`, not `OBSERVED`.
- If exact layout or type identity is unresolved, list it as a critical dependency and stop implementation until resolved.

#### 2.6 External library calls and references

- Preserve the original library program name, library label, external library address (`LIB_ADDR`), source reference address, reference type, XML line, and original attributes/JSON provenance where available.
- Verify whether evidence establishes an actual call/invocation or only an external reference. Record the strongest supported classification.
- Match the library name against `External_Libraries.csv`; do not invent library paths or behavior not evidenced by the exports.
- Preserve unresolved external references rather than dropping them or assigning them to a source function without range evidence.

#### 2.7 Pointer and memory dependencies

- Identify pointer parameters, output parameters, memory reads/writes, array indexing, pointer arithmetic, aliasing, null handling, allocation/ownership, and stack/global buffer usage.
- Record access widths and offsets, signedness where relevant, and whether memory writes are observable side effects.
- Do not assume a pointer's pointee type or layout without evidence. List unknown pointer/memory contracts as unresolved.

#### 2.8 Calling conventions and parameter storage

- Establish the calling convention (for example, register/stack argument passing, callee/caller cleanup, return register) only from Ghidra/assembly/export evidence.
- Record parameter order, storage (register or stack offset), size, signedness, and return convention.
- Cross-check the C signature in `Function_Index.csv`/`ROGUESPEAR.c` against exported assembly or authorized Ghidra evidence; decompiler types are not automatically correct.
- If the calling convention or a parameter's storage is unknown, stop before implementation and mark it unresolved.

#### 2.9 Return values and side effects

- Record return type/width, signedness, success/error/special return values, and return-register behavior where evidenced.
- Enumerate all observable side effects: output parameters, memory writes, global mutations, library calls, I/O or other external interactions, and ordering-sensitive effects.
- Record error paths and unusual/invalid input behavior where evidence supports them. Do not infer expected error behavior from naming alone.

### Ghidra preparation and authorization rules

The following apply whenever dependency investigation requires information beyond available exports:

- Use only the existing authorized Ghidra instance. Never start, launch, or create another Ghidra instance.
- Only the main agent may access Ghidra. Subagents, if used elsewhere, may only read files inside `GhidraExport/` and must never access Ghidra, its database, or Ghidra MCP.
- Obtain explicit, direct user authorization for Ghidra MCP/access for the current task before accessing it. Authorization for a previous task does not automatically authorize a later task.
- Before implementation begins, functions, variables, and datatypes must be renamed or verified in Ghidra as required by the project workflow. Record the exact objects verified/renamed, addresses, names/types, actions performed, and resulting evidence.
- Never claim that a Ghidra rename, datatype verification, inspection, or other action happened unless it actually happened in the authorized session. If it was not performed, record `UNKNOWN` or `NOT INVESTIGATED` as appropriate and do not proceed past the prerequisite gate.
- If required Ghidra work is unauthorized or unavailable, stop and record the blocking reason. Do not substitute guessed types, names, control flow, or symbols from decompiler output.

### Evidence requirements

- Every confirmed dependency and behavioural constraint must identify its source and location (address, XML line, C line, dataset key, or instruction address).
- Record contradictions between C decompilation, XML exports, and assembly rather than suppressing them.
- Failed or incomplete inspections must be documented as such; absence of evidence must not be asserted as absence of a dependency.

### Completion criteria

- Known dependencies are understood well enough to select a leaf-first implementation order.
- Each dependency is classified as verified, candidate, unresolved, external-library, or unknown relationship.
- All unresolved dependencies are explicitly listed with the missing evidence or action needed.
- Required Ghidra rename/verification prerequisites are completed and documented, or the task is stopped as `BLOCKED`/unfit for implementation.
- Pointer, memory, calling-convention, return-value, and side-effect questions have been investigated to the extent supported by evidence.

### Stopping conditions

Stop investigation and implementation if:

- existing exports are insufficient and required Ghidra access is not authorized;
- a direct call target, caller, pointer/memory contract, calling convention, parameter storage, or return convention remains unresolved and material;
- a type/layout dependency cannot be established;
- dependency evidence is contradictory and cannot be reconciled;
- a required dependency would require an unauthorized file or scope change; or
- the dependency set cannot be ordered leaf-first.

---

## 3. Function reconstruction procedure

Reconstruction is permitted only for one function in an explicitly authorized task, after Sections 1 and 2 are complete and every prerequisite gate is satisfied. No other game function may be reconstructed or modified during that task.

### Entry gate and inputs

- Authorized function identity, entry-point address, and all address ranges from the canonical index.
- Completed pre-reconstruction preparation and dependency investigation records.
- Documentation of Ghidra rename/verification prerequisite actions (or a documented `BLOCKED` entry if unavailable).
- Existing source/build files and `src/stubs.h` (if required; its absence is a stopping condition until build scaffolding is provided or authorized).
- Relevant analysis records and evidence from `Analysis/`.

### Mandatory rules

1. **One function at a time.** Only the authorized function may be under active reconstruction. Do not batch multiple functions or perform bulk edits.
2. **Leaf-first reconstruction.** Implement leaf functions before their callers; do not start a caller while a direct dependency is neither implemented nor safely represented by a stub.
3. **All called functions implemented or declared in `src/stubs.h` before implementation.** Before writing the function body, verify every called function is either already implemented or has an accurate, evidence-based declaration in `src/stubs.h`. A placeholder must not invent an unknown signature; unknown dependencies block implementation.
4. **Exact preservation of observable behaviour.** Reproduce the original function's observable results and side effects, not merely its source appearance.
5. **No refactoring or optimization.** Do not reformat unrelated code, replace operations, reorder calls/effects, simplify expressions, or otherwise refactor during reconstruction.
6. **No speculative replacement of unknown behaviour.** If an operation, path, type, constant, or effect is unknown, stop or keep the function `WIP` with the uncertainty documented; do not fill the gap with guessed code.
7. **Provenance header for every reconstructed function.** Place the required comment immediately above the function definition. Use the exact original address and available original symbol information; do not invent symbols or addresses.

Provenance header format:

```cpp
// GHIDRA: 0x004055b0 | FUN_004055b0 | STATUS: WIP
```

Replace the example values only with the actual authorized function's address, canonical/original symbol information, and one of the provenance statuses `STUB`, `WIP`, or `VERIFIED`. The header status must match the current implementation state and must never be `BLOCKED`.

### Required actions and implementation order

1. Re-check that the active task authorizes only this function and only the necessary files.
2. Confirm `src/stubs.h` contains accurate declarations for every called dependency not yet implemented. Verify signatures against evidence; mark stub provenance consistently with Section 6.
3. Write a short implementation plan in the function analysis record before editing code:
   - identity, entry point, and ranges;
   - calling convention, parameters, return type, and storage;
   - verified/candidate/unresolved dependencies and the leaf-first order;
   - constants, strings, globals, types, and side effects;
   - expected control flow and error paths from evidence;
   - test cases to be run and their evidence-based expectations;
   - stopping conditions for this function.
4. Add the provenance header with `STATUS: WIP` (or `STUB` only if creating a declaration/placeholder rather than implementing behaviour).
5. Implement the function using only evidence-supported operations. Preserve exactly:
   - constants, masks, offsets, sentinels, and literal values;
   - signed and unsigned integer widths, casts, promotions, overflow/underflow behaviour, and conversions;
   - bit shifts, rotations, and bitwise operations;
   - pointer arithmetic, memory access widths, alignment, and aliasing-relevant order;
   - loop bounds, increment/decrement timing, and termination conditions;
   - conditional ordering and short-circuit/evaluation order;
   - string literals, format strings, encoding, and escape sequences;
   - observable side effects and their order;
   - calling conventions, parameter layouts, structure layouts, and return-value conventions;
   - error handling and special/boundary return behaviour.
6. When decompiler output is ambiguous, inspect the relevant assembly/evidence through an authorized Ghidra session or documented read-only export. Do not silently choose an interpretation. Record what was checked and any remaining contradiction.
7. Keep changes narrowly limited to the authorized function and required declarations/build registration. Do not modify `GhidraExport/`, `GameData/`, or existing reference datasets.
8. Update the analysis record with implementation evidence, deviations, unresolved issues, and accurate compile/test status.

### Evidence requirements

- Every non-trivial decision must trace to a Ghidra address/instruction, exported C/XML line, reference record, or documented test/observation.
- Record constants, widths, signedness, types, calling convention, and side effects with evidence rather than assumption.
- Record any uncertain or contradictory point in the analysis record's hypotheses or unresolved questions; do not hide it in comments or code.
- Do not report a function as complete or verified before compilation, testing, and equivalence review.

### Completion criteria

- The function has an implementation or typed stub consistent with its current status (`STUB`/`WIP`/`VERIFIED`).
- The provenance header is present and accurate.
- `src/stubs.h` accurately declares every called function not yet implemented.
- All relevant evidence, decisions, and unresolved issues are documented in the function analysis record.
- The implementation has not added unrequested functions, refactoring, or unverified behaviour.
- The function is ready for the compilation and testing gates in Section 4; it is not yet `VERIFIED` solely because implementation is written.

### Stopping conditions

Stop implementation and do not guess if:

- the function identity/range is ambiguous or source provenance is missing;
- `src/stubs.h` or the required build scaffold is missing/incomplete;
- any called dependency cannot be accurately implemented or declared;
- the calling convention, parameter layout, return convention, type layout, or a required constant/string is unknown;
- decompiler/export evidence is contradictory in a way that changes behaviour;
- required expected behaviour cannot be established;
- the implementation would require modifying an unauthorized file, function, or scope; or
- the three-strike limit in Section 7 is reached without resolution.

---

## 4. Compilation and testing

Compilation and tests are separate gates. Neither gate alone establishes behavioural equivalence.

### 4.1 Compilation procedure

1. Ensure the project uses standard **C++17** and the existing **CMake** configuration supports Linux and Windows as required by the project.
2. Build with the required command from the project root:

   ```text
   cmake --build build
   ```

   If the build tree is not configured, treat configuration/provision of the build scaffold as a prerequisite; do not create an alternative build process or bypass CMake. If configuration is required, perform it only as part of the authorized task and document the setup.
3. Compile after every single reconstructed function. Do not proceed to another function while the build is broken.
4. Record build status, warnings/errors, the exact build command, and any affected files in the analysis record.
5. Fix compilation failures within the authorized scope; count failed repair attempts under Section 7. Do not hide errors with disabled warnings, type casts, or speculative code.
6. A successful compilation is **not** proof of behavioural equivalence. It only satisfies the compilation gate.

### 4.2 Testing procedure

Prepare and execute tests for the reconstructed function using cases that are applicable to its evidence-backed behaviour:

- normal inputs;
- boundary values (minimum/maximum, zero, all-bits-set, empty/full lengths, range endpoints);
- invalid inputs and malformed arguments;
- null pointers and null optional/reference values where applicable;
- signed and unsigned edge cases, integer overflow/underflow/wrap, shifts, and width conversions;
- relevant error conditions and special return paths;
- observable side effects;
- return values and output parameters;
- global state modifications and memory writes.

For each test record:

- test ID and case description;
- preconditions and initial state (arguments, registers/stack as applicable, global/memory state, environment);
- inputs;
- expected behaviour and its evidence source;
- actual observed result or `NOT_RUN`/`BLOCKED`/`UNKNOWN`;
- result status (`NOT_RUN`, `PASS`, `FAIL`, `BLOCKED`, `UNKNOWN`);
- evidence reference.

Expected results must come from traceable evidence: documented Ghidra logic/assembly, observations of the original executable, or another identified verified source. **Never invent expected results to make a test pass.** If expected behaviour is unknown, list the case as unresolved and do not label it passed.

When runtime comparison with the original executable is possible:

- Document the test setup: executable/version and hash, environment, input creation, calling harness or entry conditions, initial memory/global state, and comparison procedure.
- Use identical inputs and equivalent initial state for original and reconstructed functions.
- Compare return values, output parameters, modified memory, global state, and other relevant side effects, not just one return value.
- Record each comparison result and any discrepancy.
- Do not modify `GameData/` or original game files; use read-only references or authorized copies/harnesses outside those files only if explicitly authorized.

When runtime comparison is unavailable:

- explicitly document why it is unavailable and which behaviours therefore remain unverified;
- record what static analysis, line-by-line assembly comparison, manually derived cases, or other evidence was used instead;
- do not describe static review alone as runtime differential testing;
- keep the function `WIP` if important behaviour lacks sufficient verification evidence.

### 4.3 Build and test failure handling

- Investigate failures instead of deleting tests or weakening assertions.
- Keep build failures and test failures recorded in the analysis record.
- If compilation fails or behaviour remains ambiguous after three attempts, apply Section 7's stopping procedure.
- Do not proceed to the next function while compilation is broken or while the current function has unattended critical test failures.

### Completion criteria

- Compilation succeeds with the required C++17/CMake build command.
- Applicable tests have been executed and recorded, or explicitly documented as unavailable with the resulting verification limitation.
- No build remains broken.
- Test results, discrepancies, and remaining uncertainties are documented accurately.
- The function is ready for Section 5 behavioural equivalence review.

### Stopping conditions

Stop and record a blocker if:

- the build scaffold/configuration is absent or unsuitable and cannot be corrected within authorized scope;
- compilation cannot be made clean within three attempts;
- a test reveals a behavioural discrepancy that cannot be reconciled with evidence;
- expected results cannot be established;
- runtime comparison is required for a critical behaviour but is unavailable and insufficient static evidence exists; or
- proceeding would require modifying an unauthorized file or changing test expectations without evidence.

---

## 5. Behavioural equivalence verification

A function may be marked `VERIFIED` only after this stage establishes that all relevant observable behaviour is supported by sufficient evidence. Compilation and a limited set of passing tests are insufficient on their own.

### 5.1 Required comparison dimensions

Compare the reconstructed function against the Ghidra decompiled representation and supporting assembly/export evidence for all applicable dimensions:

- function signature and symbol/address identity;
- calling convention and parameter layout/storage;
- parameter handling, including null/invalid/out-of-range behavior;
- return values, width, signedness, and special/error returns;
- control flow, block ordering, and reachability;
- branch conditions, comparisons, signedness of comparisons, and short-circuit behavior;
- integer widths, promotions, casts, overflow/underflow, shifts, rotations, and floating-point precision where applicable;
- pointer arithmetic, memory access widths/offsets, reads/writes, aliasing, and layout;
- global state reads/writes and modification order;
- constants, bit masks, offsets, string literals, format strings, and encoding;
- error handling and exceptional paths;
- observable side effects and their order;
- relevant dependency behaviour (implemented callees/stubs, library calls/references, types, globals).

Do not treat two implementations as equivalent merely because they produce the same result for a typical input. Do not introduce extra side effects or remove/reorder operations unless behavioural equivalence has been established.

### 5.2 Evidence-based comparison against Ghidra

- Compare each relevant operation and control-flow path in the reconstructed code against the Ghidra decompiler representation and assembly/export evidence.
- Record the evidence source and location for each comparison: function entry, assembly instruction addresses, decompiled C lines, XML/export lines, dataset records.
- Resolve or explicitly document decompiler-vs-assembly conflicts. Never omit contradictory evidence.
- Verify that every constant, offset, width, signedness choice, branch condition, call order, and side effect is supported.
- Verify dependency assumptions: called functions declared in `src/stubs.h`, datatype layouts, global accesses, and external references.

### 5.3 Differential testing against the original executable

When a reliable runtime comparison is available:

- use the documented Section 4 test setup;
- use identical inputs, initial state, and equivalent execution environment;
- cover normal, boundary, invalid, null, signed/unsigned, error-path, and side-effect cases applicable to the function;
- compare return values, output parameters, modified memory, global state, and all relevant side effects;
- record every case, result, discrepancy, and evidence source;
- where a test cannot be run, state why and keep the limitation visible.

### 5.4 Distinguishing evidence levels

Do not equate these outcomes:

| Outcome | Meaning | Sufficient for `VERIFIED`? |
|---|---|---|
| **Compiles successfully** | C++17/CMake build succeeds with no broken build. | No. |
| **Passes available tests** | The executed cases match their expected results. | Only if tests cover the relevant behaviour and expected results are evidence-based; not sufficient for untested paths. |
| **Matches documented Ghidra logic** | Code can be traced to the decompiled/assembly evidence for the relevant paths. | Necessary but not alone sufficient when runtime/observable behaviour remains unverified. |
| **Demonstrates behavioural equivalence** | All relevant observable behaviour is supported by sufficient traceable evidence, including applicable runtime comparison or documented equivalent verification, with no unresolved critical discrepancy. | Yes, together with compilation and testing evidence. |

### 5.5 Verification decision

A function may transition to `VERIFIED` only when all of the following hold:

- compilation succeeds cleanly under the required C++17/CMake build;
- the implementation matches the available Ghidra logic for all relevant paths;
- relevant behaviour has been tested, or unavailable runtime comparison is explicitly documented and the remaining behaviour is supported by sufficient evidence;
- observable behaviour—return values, side effects, global changes, error handling, and relevant dependencies—is supported by sufficient evidence;
- no unresolved critical discrepancies remain;
- verification method, evidence references, test results, and limitations are recorded in the function analysis record;
- the function analysis record's reconstruction and validation statuses reflect the actual state.

If an important behaviour cannot be verified, **do not label the function `VERIFIED`**. Retain `WIP`, record the unresolved question/limitation, and identify the missing evidence or test capability.

### 5.6 Completion criteria

- All applicable verification dimensions have been compared and recorded with evidence.
- Compilation succeeds.
- Applicable tests and differential comparisons are executed or explicitly documented as unavailable.
- No unresolved critical discrepancy remains.
- Verification method and results are recorded in the analysis record and provenance status is updated only if all criteria are met.

### 5.7 Stopping conditions

Stop verification and keep the function unverified if:

- any important observable behaviour lacks sufficient evidence;
- static/assembly/decompiler evidence conflicts with observed behaviour;
- runtime comparison is unavailable for a critical behaviour and no sufficient alternative evidence exists;
- a dependency's behaviour or type layout remains unresolved;
- a test fails and cannot be reconciled;
- required Ghidra evidence is missing or unauthorized; or
- three strikes are reached.

---

## 6. Function status definitions

Provenance-header statuses are exactly `STUB`, `WIP`, and `VERIFIED`. They describe source-code state. They do not replace the analysis reconstruction/validation statuses or the `BLOCKED` investigation/tracking state.

### 6.1 `STUB`

A function is `STUB` when:

- a function declaration or placeholder exists;
- intended identity and signature are documented where known;
- behaviour has not been reconstructed;
- no claim of behavioural equivalence is made.

Use:

```cpp
// GHIDRA: 0x004055b0 | FUN_004055b0 | STATUS: STUB
```

If signature/identity is unknown, record the unknown explicitly; do not invent a signature. A stub must not be represented as working logic.

### 6.2 `WIP`

A function is `WIP` when:

- reconstruction has started;
- some logic has been implemented;
- the implementation is incomplete or behavioural equivalence has not been established;
- known uncertainties are documented in the analysis record;
- compilation and testing status are reported accurately (including failures or unavailability).

Use:

```cpp
// GHIDRA: 0x004055b0 | FUN_004055b0 | STATUS: WIP
```

A `WIP` function remains `WIP` if compilation succeeds but testing/equivalence is incomplete, if runtime comparison is unavailable, or if any critical uncertainty remains. A blocked function's provenance header remains `WIP` if logic was already started (or `STUB` if only a declaration exists); the tracking state records `BLOCKED`.

### 6.3 `VERIFIED`

A function is `VERIFIED` only when:

- its implementation compiles cleanly;
- it matches the available Ghidra logic;
- relevant behaviour has been tested, or unavailable testing is explicitly documented and the remaining behaviour has sufficient evidence;
- observable behaviour is supported by sufficient evidence;
- no unresolved critical discrepancies remain;
- verification evidence is recorded in the function analysis record.

Use:

```cpp
// GHIDRA: 0x004055b0 | FUN_004055b0 | STATUS: VERIFIED
```

A function must never transition to `VERIFIED` merely because it compiles, passes a limited example, or matches a typical-path expectation.

### 6.4 `BLOCKED` tracking state

`BLOCKED` is an investigation/tracking state, not a provenance-header status.

When a function cannot proceed because evidence, authorization, resources, or unresolved ambiguity prevent continuation:

- mark the function `BLOCKED` in `Docs/TASKS.md` (the existing `TASK.md`-equivalent tracking file);
- document its address and blocking reason in `Docs/NOTES.md` (the existing `NOTES.md` file);
- record the blocker and unresolved questions in the function analysis record;
- leave the provenance header at its actual source state (`STUB` or `WIP`), never `BLOCKED`;
- do not claim completion or verification.

If new evidence or authorization becomes available in a later authorized task, the function may be reopened from its recorded state.

### 6.5 Status transition and consistency rules

| Transition | Allowed only when |
|---|---|
| absent -> `STUB` | A declaration/placeholder and known identity/signature are recorded, with no behavioural claim. |
| `STUB` -> `WIP` | Implementation has begun and some logic exists; uncertainties and compile/test status are recorded. |
| `WIP` -> `VERIFIED` | All Section 4 and Section 5 gates pass; verification evidence and record are complete. |
| `VERIFIED` -> `WIP` | New contradictory evidence or a discovered failure reopens the function; document why. |
| any active state -> `BLOCKED` tracking state | Work cannot proceed; update tracking/notes while keeping the actual `STUB`/`WIP` header. |

The analysis record's `reconstruction_status` and `validation_status` must remain separate and accurate. Do not use `VERIFIED` in a source header while the record still says the reconstruction is unverified or validation is incomplete.

### 6.6 Completion criteria

- Every reconstructed or placeholder function has a provenance header using exactly one of `STUB`, `WIP`, or `VERIFIED` that matches its actual source state.
- No provenance header uses `BLOCKED`; any blocked investigation is recorded in `Docs/TASKS.md` and `Docs/NOTES.md` with its address and reason.
- `STUB` makes no behavioural-equivalence claim; `WIP` records incomplete work and uncertainties accurately; `VERIFIED` is used only after all Section 4 and Section 5 gates pass.
- The analysis record's `reconstruction_status` and `validation_status` remain separate and accurately reflect the work performed.

---

## 7. Failure handling and stopping conditions

### 7.1 Three-strike rule

Apply the project's three-strike rule to focused attempts to resolve compilation failure or behavioural ambiguity for one function:

- An attempt is one documented focused repair/investigation cycle with a stated hypothesis, change or inspection, and result.
- Record each attempt number, what was tried, command/evidence used, outcome, and why it failed or remained ambiguous.
- If compilation fails or function behaviour remains ambiguous after **three attempts**, stop work on that function. Do not continue speculative implementation.

### 7.2 Required actions after the third strike

1. Stop work on that function.
2. Revert only the changes specific to the failed reconstruction attempt.
3. Preserve unrelated existing work.
4. Mark the function `BLOCKED` in `Docs/TASKS.md`.
5. Document its address and reason in `Docs/NOTES.md`.
6. Move to another eligible function only if the current task authorizes that selection; otherwise stop and report. Do not silently expand task scope.

### 7.3 Reverting failed work

Revert failed changes manually and narrowly within the authorized source files; do not use Git commit/reset/checkout or other Git history operations to erase work. Preserve the analysis record's audit trail of attempts and evidence. If the pre-attempt state cannot be safely restored without risking unrelated work, stop and report the situation rather than deleting or overwriting unrelated files.

### 7.4 Other stopping conditions

Stop the relevant stage and record the condition when:

| Condition | Required response |
|---|---|
| Missing Ghidra evidence or required source export unavailable | Stop implementation; record missing evidence as `UNKNOWN`/`NOT INVESTIGATED`; request authorized inspection/evidence if needed. |
| Ghidra access not authorized or existing instance unavailable | Stop before Ghidra/MCP use; mark prerequisite not performed; do not substitute guesses. |
| Unknown calling convention or parameter storage | Stop before implementation; list unresolved dependency. |
| Unresolved critical dependency | Stop implementation; document dependency and unblock action. |
| Insufficient type/layout information | Stop before implementation; do not invent types or fields. |
| Contradictory decompiler/assembly/export evidence | Stop affected decision; preserve all evidence; investigate under authorization. |
| Unable to establish expected behaviour | Do not invent tests or expected results; keep `WIP`/unresolved or block. |
| Compilation remains broken after three attempts | Apply three-strike actions in 7.2. |
| Behaviour remains ambiguous after three attempts | Apply three-strike actions in 7.2. |
| Missing required build scaffold or `src/stubs.h` dependency information | Stop; treat as prerequisite/blocker; do not bypass CMake or invent signatures. |
| Required change outside authorized scope | Stop and request authorization; do not modify unrelated files. |
| Unresolved critical discrepancy in verification | Do not mark `VERIFIED`; retain `WIP`, record discrepancy, and stop/seek resolution. |

### 7.5 Resumption

A `BLOCKED` function may be resumed only in a later authorized task when the missing evidence, authorization, or resource is available. Start by reviewing the existing analysis record and prior failed attempts; do not erase their history or pretend the three-strike history did not occur.

### Completion criteria

- The stop decision is recorded in the appropriate stage and analysis record.
- Failed attempt changes are safely reverted within scope, with unrelated work preserved.
- `Docs/TASKS.md` and `Docs/NOTES.md` reflect the `BLOCKED` tracking state and reason when applicable.
- Provenance header remains a valid source status (`STUB` or `WIP`), not `BLOCKED`.
- No speculative continuation occurs after the third strike or another defined stop condition.

---

## 8. Documentation and provenance

### 8.1 Function analysis record

Use the existing infrastructure:

- `Analysis/Function_Analysis_Record_Template.md` as the human-readable record structure (sections 1–16).
- `Analysis/Function_Analysis_Record.schema.json` as the JSON Schema Draft 2020-12 companion when a machine-readable record is produced.
- `Analysis/Function_Index.csv` and `Analysis/Function_Address_Ranges.csv` for canonical identity and ranges.
- Relevant supporting datasets catalogued in `Analysis/Reference_Index.md` (references, globals, strings, datatypes, external libraries, relocations, XML metadata).

When an authorized task creates a per-function record, store it under `Analysis/` (for example, under a future `Analysis/Function_Records/` directory using a deterministic address-and-symbol filename). Do not overwrite an existing record without explicit authorization; extend it while preserving prior evidence and history. Do not create duplicate analysis directories elsewhere in the project.

### 8.2 Required record content

Every investigation record must retain its Ghidra address and available symbol information and document at least:

- identity, match status, library flag, Ghidra export hashes, and dataset provenance;
- entry point and every address range with source evidence;
- C signature/source lines and parse status where present, or explicit absence/unknown;
- parameters, return type, storage, and calling-convention evidence;
- observed behaviour only in the observation section;
- control flow, branches, loops, and error paths with evidence;
- global data, strings/constants, datatype, external-library, and relationship dependencies;
- verified, candidate, unresolved, external-library, and unknown classifications;
- supporting evidence with source file, concrete location, excerpt/value, and status;
- contradictory evidence and hypotheses kept separate from observations;
- unresolved questions and missing evidence;
- test cases, expected/actual results, and verification status;
- Ghidra rename/verification actions actually performed, or their `NOT INVESTIGATED`/unknown state.

### 8.3 Evidence references

For every significant conclusion, record:

- the exact source file path (for example, `Analysis/Function_Address_Ranges.csv`, `Analysis/Extracted_References.csv`, `Analysis/DataTypes.csv`, `GhidraExport/ROGUESPEAR.c`, `GhidraExport/ROGUESPEAR.xml`, or authorized assembly evidence);
- a concrete address, XML line/range, C line/range, dataset record key, or instruction location;
- the relevant field values or excerpt actually relied on;
- the evidence/claim status.

Preserve the distinction among:

- **`OBSERVED`** — directly supported by named evidence;
- **`INFERRED`** — derived from stated evidence with reasoning;
- **`HYPOTHESIS`** — proposed explanation not established, kept separate from observations;
- **`UNKNOWN`** — unknown or blocked by conflicting/missing information;
- **`NOT INVESTIGATED`** — not checked; do not present this as absence of the feature.

The JSON Schema uses the machine-readable token `NOT_INVESTIGATED` with an underscore while the Markdown template displays `NOT INVESTIGATED`; treat them as the same status concept and document the mapping when producing JSON.

### 8.4 Provenance and dataset caution

- Do not modify, move, or delete anything inside `GhidraExport/` or `GameData/`.
- `Analysis/Function_Index.csv`, `Function_Address_Ranges.csv`, `Reference_Index.md`, and supporting extracted datasets are reference infrastructure; do not overwrite them during reconstruction unless explicitly authorized. Preserve their provenance in each record.
- Candidate correlation datasets (`Global_Data_Candidates.csv`, `Global_Symbol_Correlation.csv`, and candidate fields in `Globals_Extraction.json`) remain candidate material unless independently verified.
- `Analysis/Globals.csv` and `Analysis/Strings.csv` are incomplete placeholder material and must not be used as evidence.
- Keep every significant reconstruction decision traceable to Ghidra evidence or a documented observation; preserve original constants, offsets, widths, bit operations, strings, and behaviour.

### 8.5 Separate reconstruction and validation statuses

- Record `reconstruction_status` and `validation_status` separately in the section 16 tables and/or JSON schema properties.
- Never collapse “implementation exists,” “build passes,” “tests pass,” and “behavioural equivalence verified” into one status.
- Update statuses only after the corresponding gates are actually met. Report compilation/testing limitations and unresolved discrepancies honestly.
- When producing JSON, validate it as JSON syntax and—only if a conforming Draft 2020-12 validator is available—perform schema validation. Do not describe syntax parsing alone as full JSON Schema validation.

### 8.6 Ongoing updates and reporting

- Update the analysis record during each stage, not only at the end.
- Record the exact files created, modified, or removed during a task in the final report, along with evidence-referenced findings, unresolved issues, and stopping reasons.
- Record failed attempts and contradictory evidence; do not delete inconvenient history.
- Do not claim a Ghidra rename/verification, compilation, test, or equivalence check was performed unless it actually was.

### Completion criteria

- The function record follows the template structure (and schema where used) and is stored under `Analysis/`.
- Identity, provenance, ranges, dependencies, evidence, contradictions, hypotheses, unresolved questions, tests, and separate statuses are recorded.
- Every significant conclusion has a traceable evidence reference or an explicit unknown status.
- Source and dataset provenance is preserved without modifying reference exports or existing reference datasets.
- Status changes and verification limits are accurately reflected.

---

## 9. Final workflow overview

Use the following ordered workflow for each authorized function. Every stage has an explicit completion gate; do not enter a stage while the preceding gate is unmet. Any stopping condition from Sections 1–8 halts progress and triggers the appropriate documentation/`BLOCKED` handling.

| # | Stage | Required inputs and actions | Completion gate |
|---:|---|---|---|
| 1 | **Function selection and pre-reconstruction preparation** | Confirm authorized address; locate in `Function_Index.csv`; enumerate and validate ranges in `Function_Address_Ranges.csv`; review existing record; identify callers/callees with evidence; survey globals, strings/constants, datatypes, external refs; list unresolved questions; classify dependencies; decide leaf-first suitability. | Identity, provenance, known dependencies, classifications, leaf-first decision, and explicit unresolved-question list documented. Stop if ambiguous/unlocatable. |
| 2 | **Source verification** | Verify canonical address/entry point/ranges and Ghidra export hashes/provenance; check C/XML source lines and existing evidence; record contradictions and missing sources. | Source identity and provenance verified against existing reference infrastructure; mismatches or missing evidence documented and blocking decisions resolved. |
| 3 | **Dependency investigation** | Investigate direct calls, callers/callees, globals, strings/constants, datatypes/layouts, external refs, pointers/memory, calling convention, returns and side effects using Section 2; classify verified/candidate/unresolved/external/unknown; list missing evidence and implementation order. | Dependencies classified sufficiently to choose a leaf-first implementation order; every unresolved dependency explicitly recorded with needed resolution. |
| 4 | **Ghidra preparation and authorization** | Obtain explicit task authorization if Ghidra access is needed; use only the existing Ghidra instance; only main agent accesses it; rename/verify required functions, variables, and datatypes; record exact actions/evidence; never claim unperformed operations. | Required authorization obtained and required Ghidra renames/verifications actually performed and documented, or work is stopped as `BLOCKED`. |
| 5 | **Implementation planning** | Confirm leaf-first readiness; verify every called function is implemented or accurately declared in `src/stubs.h`; document signature/calling convention/return/params, dependencies, constants, strings, types, side effects, ambiguity resolution, test expectations, and stopping conditions in the analysis record. | All called functions implemented/declared in `src/stubs.h`; prerequisites met; plan and evidence complete; no unresolved critical dependency; no speculative plan. |
| 6 | **Reconstruction** | Implement one function only with exact observable-behaviour preservation, no refactoring/optimization, no speculative replacement, required provenance header, exact widths/constants/order/side effects; update analysis record with evidence and uncertainties. | Function has implementation or typed stub consistent with current status (`STUB`/`WIP`); provenance header present; evidence and unresolved issues documented; only authorized scope changed. |
| 7 | **Compilation** | Build C++17/Linux-Windows CMake project with `cmake --build build` immediately after the function; fix within scope; count attempts per Section 7; record command/result. | Build succeeds cleanly; no broken build remains; build status recorded. Stop/revert at three failed attempts. |
| 8 | **Testing** | Design evidence-based normal, boundary, invalid, null, signed/unsigned, error, return, side-effect, and global-state cases; execute or document unavailability; compare against original executable when possible; record expected evidence, actual results, and statuses. | Applicable tests executed or explicitly documented unavailable; results/discrepancies recorded; no invented expected results; failures resolved or handled. |
| 9 | **Behavioural equivalence review** | Compare signature/calling convention/params/returns/control flow/branches/widths/pointers/globals/constants/strings/errors/side effects/dependencies against Ghidra logic; use differential testing when available; distinguish compile/test/static/equivalence levels; record evidence and limitations. | All relevant observable behaviour sufficiently evidenced; compilation succeeds; verification method/results recorded; no unresolved critical discrepancy, or function remains `WIP`/stopped. |
| 10 | **Status update and documentation** | Assign provenance status only per Section 6; keep reconstruction/validation statuses separate; update the analysis record/template/schema and `Docs/TASKS.md`/`Docs/NOTES.md` for tracking/blockers; record files changed, evidence, unresolved issues. | Documentation and statuses accurately match actual work; VERIFIED only if Section 5 gate passed; BLOCKED tracking documented without using it as header status. |
| 11 | **Human review and version-control checkpoint** | Present human-readable report with files created/modified, validation/testing evidence, unresolved questions, blockers, and limitations; human reviews; AI performs no Git staging, commit, or push. | Human review completed and next action/authorization recorded. Git staging/commits remain under human control; do not begin another function without explicit authorization. |

### Git and project ownership

- AI agents must never commit or push changes using Git, OpenCode integrations, or any other tool capable of committing/pushing.
- Version-control checkpoints are human-controlled: the agent may report changed files and evidence, but staging, commits, branch/history changes, and pushes remain human operations.
- No current `AGENTS.md` instruction was found that conflicts with human-controlled staging/commits. Do not silently edit `AGENTS.md` or project tracking files to resolve policy differences; report conflicts and await authorization.
- Complete only the explicitly assigned task. Completing a function or reaching a checkpoint does not authorize the next function, reconstruction, Ghidra access, or other scope expansion.
