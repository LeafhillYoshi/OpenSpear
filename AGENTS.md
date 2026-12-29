# Rules for agents #

## Main pillars ##
- One function at a time.
- Reconstructed function must reproduce 1:1 results.
- Preserve the behaviour, not the appearance of the code.
- No invented types, addresses or symbols.
- Only main agent is allowed to access Ghidra.
- Preserve Ghidra provenance.
- Never edit, move or remove Ghidra exports INSIDE GhidraExport/.
- No refactoring during reconstruction.
- No Ghidra access without explicit, direct authorization from the user for the task in question.
- Never create another Ghidra instance.
- Subagents can be deployed to read Ghidra exports INSIDE GhidraExport/ to get data from them. Nowhere else.
- An incomplete but evidence-supported analysis is preferable to a complete but speculative reconstruction.
- A failed inspection is not evidence of absence.
- Agents must never create Git commits or push changes to any remote repository.
- This restriction applies to Git commands, OpenCode integrations and any other tools capable of committing or pushing changes.
- When a required file's absolute path is already established, use that path directly. Do not repeatedly search for it using glob or workspace indexing tools. If a search tool fails, verify accessibility using direct filesystem operations before concluding that a file is missing.

## Analysis and evidence ##

- Treat all Ghidra exports as reference material, not original source code.
- Never assume decompiler-generated variable names, types or control flow are correct without supporting evidence.
- When decompiler output is ambiguous, inspect the relevant assembly through the authorized Ghidra session.
- Every reconstructed function must retain its original Ghidra address and available symbol information.
- Distinguish between confirmed facts, reasonable assumptions and unknown information.
- Never present an assumption as a confirmed fact.
- When information is insufficient to reconstruct a function reliably, stop and document what is missing.
- Preserve original constants, strings, offsets, bit operations and numerical widths unless evidence establishes otherwise.
- Every significant reconstruction decision must be traceable to supporting Ghidra evidence.
- Reference the relevant Ghidra address, assembly instructions, cross-references or exported material whenever applicable.
- Never remove or omit contradictory evidence merely because it conflicts with the current reconstruction.

## Inventory accuracy ##
- Never assume a directory is empty without explicitly listing its contents.
- Directory existence does not establish that its contents have been inspected.
- Verify the existence and contents of every directory relevant to the assigned task.
- Distinguish between an empty directory, an inaccessible directory and a directory that has not been inspected.
- Never report files as missing without verifying their absence.
- If an inventory result is incomplete or ambiguous, repeat the inspection before drawing conclusions.
- Verify reported filenames and paths against actual command output.

## Behavioural equivalence (1:1 reconstruction)

- 1:1 reconstruction means reproducing the original function's observable behaviour, not its original source-code structure or formatting.
- Given equivalent inputs, initial program state and execution environment, the reconstructed function must produce equivalent outputs and side effects.
- Preserve return values, output parameters, pointer modifications, memory writes and global state changes.
- Preserve the original function's relevant execution order and function-call behaviour.
- Preserve original numerical behaviour, including integer widths, signedness, overflow, underflow, shifts, bitwise operations, floating-point precision and type conversions.
- Preserve relevant calling conventions, parameter layouts, structure layouts and return-value conventions.
- Reproduce error handling, special return values and behaviour involving invalid or unusual inputs.
- Do not remove, reorder or replace operations unless their behavioural equivalence has been established.
- Do not assume that two implementations are equivalent merely because they produce the same result for a typical input.
- Do not introduce additional side effects that were not present in the original function.
- Internal implementation details may differ only when they do not change observable behaviour or violate the original function's interface.

### Equivalence verification

- Compare the reconstructed function against the original executable whenever a reliable test method is available.
- Use identical inputs and equivalent initial states when comparing the original and reconstructed functions.
- Compare return values, modified memory, global state and other relevant side effects.
- Include normal inputs, boundary conditions and error conditions in testing.
- When direct comparison is unavailable, document which aspects of behaviour have been verified through static analysis and which remain unverified.
- A function must not be marked VERIFIED solely because it compiles or produces an expected result for a limited number of inputs.
- If behavioural equivalence cannot be established, retain the WIP status and document the outstanding uncertainties.

## Scope and file management ##

- Only modify files necessary for the currently authorized task.
- Never overwrite existing work without explicit authorization.
- Agent is not an file manager. Create documents at the root of the project unless explicitly defined otherwise.
- Never modify, move, rename or delete files inside GhidraExport/.
- All analysis documents and generated files must be stored outside GhidraExport/.
- Do not modify GameData files unless explicitly instructed.
- Do not perform bulk changes across multiple functions.
- If the task requires changes outside its original scope, stop and request authorization.
- ALWAYS report if creating the file with the exact location.

## Agent delegation ##

- The main agent is responsible for coordinating all work and reviewing subagent findings.
- Subagents may only read files located inside GhidraExport/.
- Subagents must have read-only access to the export directory.
- Subagents must never access the Ghidra application, Ghidra database or Ghidra MCP server.
- Subagents must never access files or directories outside GhidraExport/.
- Subagents must not create additional agents or delegate their assigned work.
- All implementation and project modifications must be performed by the main agent.

## Verification and reporting ##

- Compile the project after each reconstructed function.
- Compilation success does not establish behavioural equivalence.
- Test reconstructed functions against the original executable whenever a reliable comparison method is available.
- Test normal execution paths, boundary conditions and error paths where applicable.
- Never label a function VERIFIED without supporting analysis and verification evidence.
- Record unresolved discrepancies instead of silently working around them.
- Report exactly which files were created, modified or removed during a task.
- Never claim to have performed an operation that was not actually completed.
- Reports have to ALWAYS be readable by humans.
- Explain technical findings in natural language.
- Avoid unexplained abbreviations, raw data dumps and machine-generated output as the sole form of reporting.
- Tables and structured data are permitted when they improve readability.
- Clearly identify completed work, outstanding work, uncertainties and encountered problems.
