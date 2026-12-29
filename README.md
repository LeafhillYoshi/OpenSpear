# OpenSpear

**OpenSpear** is a human-directed reverse-engineering and reconstruction project focused on *Tom Clancy's Rogue Spear*.

The goal is to understand and reconstruct the original executable's functionality, one function at a time, using Ghidra, static analysis, and modern C++. The priority is preserving observable behaviour rather than merely recreating appearances or guessing at the original implementation.

## Project status

| Metric | Count |
|---|---:|
| Functions identified in Ghidra export | **374** |
| Functions with matching C decompilation entries | 354 |
| Functions implemented | **4** |
| Functions fully verified | **0** |
| Functions currently in progress | **0** |

*Progress counters are maintained manually. An implementation is not considered verified merely because it compiles or passes tests based on static analysis.*

## Project philosophy

- **One function at a time.** Keep reconstruction focused and manageable.
- **Evidence before implementation.** Use Ghidra exports, disassembly, references, and original executable data.
- **Preserve behaviour.** Reconstruct what the original code does, not what we think it should do.
- **No invented information.** Unknown types, purposes, and relationships remain explicitly unknown until evidence supports them.
- **Document everything.** Preserve evidence, assumptions, uncertainties, and verification results.
- **Verify honestly.** Distinguish static correspondence from actual runtime equivalence.

Original Ghidra exports and game data are treated as reference material and kept separate from reconstructed source code.

## Human direction and AI assistance

OpenSpear is managed and directed by its human project owner, Jani.

The project owner controls the entire operation: priorities, function selection, task scope, implementation authorization, review, and acceptance of results.

AI agents are tools used to assist with analysis, implementation, and documentation. They operate under explicit instructions and do not independently expand assignments, change priorities, or authorize additional work.

**The human makes the decisions. What the project owner says goes. The AI does the assigned work.**

## Models and tools

Models used during development include:

- **Qwen3 14B (Ollama):** Early local experimentation and analysis assistance.
- **DeepSeek V4.1 Flash 1214:** Current analysis and implementation assistance through OpenCode.
- **ChatGPT (GPT-6):** Planning, technical review, workflow design, and task preparation.

AI-generated work is treated as a starting point for inspection, not automatically accepted as fact.

Other tools and technologies:

- Ghidra
- C++17
- CMake
- OpenCode
- Ollama
- Git

## Current reconstruction progress

| Address | Original symbol | Status |
|---|---|---|
| `0x0041e980` | `FUN_0041e980` | Implemented, unverified |
| `0x00417660` | `FUN_00417660` | Implemented, unverified |
| `0x004174f0` | `FUN_004174f0` | Implemented, unverified |
| `0x0041a060` | `FUN_0041a060` | Implemented, unverified |

These functions currently pass their deterministic native test suites. None of them has been verified through runtime differential testing against the original executable.

## Technical notes

The original Rogue Spear executable is a 32-bit Windows PE executable (PE32/i386).

Development currently takes place on Linux using a native x86-64 build. Consequently, successful native compilation and testing do not automatically establish equivalence with the original executable's ABI, calling conventions, or runtime behaviour.

These differences are documented as part of the reconstruction process.

## Project structure

```text
OpenSpear/
├── Analysis/
│   └── Function_Records/
├── Docs/
├── GameData/          # Original game data (excluded from Git)
├── GhidraExport/      # Original Ghidra exports (excluded from Git)
├── src/
├── tools/
├── CMakeLists.txt
├── AGENTS.md
└── README.md
```

## Disclaimer

OpenSpear is an independent educational and technical reverse-engineering project. It is not affiliated with, endorsed by, or associated with Ubisoft or the original developers of Rogue Spear.

Original game assets and executable data are maintained separately from reconstructed source code.
