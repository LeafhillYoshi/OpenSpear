
# OpenSpear — Task Queue

## General instructions

- Tasks must be completed individually and in their specified order unless explicitly instructed otherwise.
- Only work on the task explicitly assigned by the user.
- Completing a task does not authorize starting the next task.
- Do not interpret future tasks as permission to perform them.
- Every task must have a clearly defined objective and completion criteria.
- If a task cannot be completed within its defined scope, stop and report the problem.
- Do not silently expand the scope of an assigned task.
- Report completed work in a human-readable format.
- Update task status only when the corresponding work has actually been completed and verified.

## Task status definitions

- NOT STARTED: Work has not begun.
- IN PROGRESS: Work is currently underway.
- BLOCKED: Work cannot continue because information, authorization or resources are missing.
- COMPLETE: All completion criteria have been satisfied.
- INCOMPLETE: Some work was completed, but one or more completion criteria remain unmet.

---

# Phase 1 — Project preparation

## T-001: Project structure inventory

**Status:** COMPLETE

**Objective:**

Establish an accurate overview of the current project structure and existing files.

**Scope:**
- Inspect the project directory structure.
- Identify existing documentation, source files and supporting directories.
- Identify the locations of GhidraExport/ and GameData/.
- Inspect Git status without modifying the repository.

**Restrictions:**
- Read-only operation.
- No Ghidra access.
- No file creation, modification or deletion.
- No subagent delegation.

**Completion criteria:**
- Project directory structure has been documented.
- Existing files and directories have been identified.
- Existing Git changes have been reported.
- No files have been modified.

## T-002: Ghidra export inventory

**Status:** COMPLETE

**Objective:**

Identify and document the contents of GhidraExport/.

**Scope:**
- Enumerate all exported files.
- Record filenames, extensions and file sizes.
- Identify file formats using available metadata and file inspection.
- Examine representative export files to understand their contents.
- Determine whether the exports contain individual functions, complete program listings, data structures or other information.
- Identify possible relationships between different export files.

**Restrictions:**
- GhidraExport/ is strictly read-only.
- No Ghidra application or MCP access.
- Do not modify, move, rename or delete exported files.
- Do not assume file contents based solely on extensions.

**Completion criteria:**
- All exported files have been inventoried.
- File formats and contents have been identified wherever possible.
- Unidentified or ambiguous files are clearly documented.
- Findings are presented in a human-readable report.

## T-003: GameData inventory

**Status:** COMPLETE

**Objective:**

Establish an overview of the available game data.

**Scope:**
- Enumerate files and directories inside GameData/.
- Record file extensions and sizes.
- Identify recognizable file formats.
- Document potentially relevant data files and their possible purposes.

**Restrictions:**
- GameData/ is strictly read-only.
- No modifications to original game data.
- Do not make assumptions about undocumented file formats.

**Completion criteria:**
- GameData directory structure has been documented.
- Available file formats have been identified wherever possible.
- Unknown formats and unresolved questions have been recorded.

## T-004: Create analysis reference index

**Status:** COMPLETE

**Objective:**

Establish searchable reference material from the available Ghidra exports.

**Scope:**
- Determine which exports can be used to construct a function index.
- Identify available function addresses and symbols.
- Identify available imports, exports, strings and data structures.
- Identify relationships between functions where the exported information supports them.
- Design a consistent format for future analysis records.

**Restrictions:**
- Never modify GhidraExport/.
- Do not invent missing information.
- Do not begin function reconstruction.
- All generated reference material must be stored inside Analysis/. If not able to do it, place it to the root of the project and report it.
- Do not create duplicate analysis directories elsewhere in the project.
- Never store generated material inside GhidraExport/.
- Preserve a clear directory structure inside Analysis/ as the amount of reference material grows.
- All generated reference material is stored in Analysis/.
- Existing project files outside Analysis/ remain untouched.

**Completion criteria:**
- The available information has been categorized.
- A function reference index has been produced, if the exports contain sufficient information.
- Missing information and limitations are documented.
- The index can be used to locate individual functions for future investigation.

---

# Phase 2 — Reconstruction preparation

## T-005: Establish function analysis template

**Status:** NOT STARTED

**Objective:**

Create a standardized record for analysing and reconstructing individual functions.

**Scope:**
- Define required function identification information.
- Define how Ghidra evidence and dependencies are recorded.
- Define how assumptions and unknowns are documented.
- Define reconstruction and verification statuses.

**Completion criteria:**
- A reusable function analysis template exists.
- The template preserves Ghidra provenance.
- The template supports incomplete and verified analyses.

## T-006: Establish reconstruction workflow

**Status:** NOT STARTED

**Objective:**

Define a repeatable workflow for reconstructing individual functions.

**Scope:**
- Define dependency investigation.
- Define function reconstruction procedure.
- Define compilation and testing requirements.
- Define behavioural equivalence verification.
- Define conditions for assigning STUB, WIP and VERIFIED statuses.

**Completion criteria:**
- A documented reconstruction workflow exists.
- Each stage has clear completion criteria.
- The workflow complies with AGENTS.md.

---

# Phase 3 — Function reconstruction

Not yet scheduled.

Individual function reconstruction tasks will be added only after the preparation phases establish sufficient reference information.

Each reconstruction task must identify:

- Original Ghidra address.
- Original symbol, if available.
- Function dependencies.
- Required reference material.
- Expected output files.
- Verification requirements.
- Task-specific authorization.

Only one function may be reconstructed per assigned task.
