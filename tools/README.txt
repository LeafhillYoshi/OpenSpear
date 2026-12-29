OpenSpear - remaining Ghidra reference extractors
================================================

Contents
--------
extract_globals.py
    Correlates PROGRAM/DATA/DEFINED_DATA records with PROGRAM/SYMBOL_TABLE/SYMBOL
    records by exact address. Keeps all symbols, including unmatched symbols.
    An address match is not treated as proof of semantic variable identity.

extract_strings.py
    Selects string-like DEFINED_DATA records and resolves addresses to file
    offsets through PROGRAM/MEMORY_MAP/MEMORY_SECTION/MEMORY_CONTENTS. Reads
    actual bytes from the mapped backing file (normally ROGUESPEAR.bytes).
    It does not guess strings from decompiler labels or names.

extract_references.py
    Extracts every record under PROGRAM/MARKUP, the external library table,
    and relocation table, preserving original attributes and XML source lines.

Requirements
------------
Python 3.10+; standard library only. Each tool includes a --self-test.

Install
-------
Copy the three .py files into the existing OpenSpear/tools/ directory.
Run the commands below from the OpenSpear project root.

Commands
--------

python3 tools/extract_globals.py \
  "GhidraExport/ROGUESPEAR.xml" \
  --expected-sha256 c60cc84f84168cb8f2ec7185139a423232a37a839140add5250a87694828acde \
  --output-dir "Analysis"

python3 tools/extract_strings.py \
  "GhidraExport/ROGUESPEAR.xml" \
  --expected-sha256 c60cc84f84168cb8f2ec7185139a423232a37a839140add5250a87694828acde \
  --bytes-file "GhidraExport/ROGUESPEAR.bytes" \
  --output-dir "Analysis"

python3 tools/extract_references.py \
  "GhidraExport/ROGUESPEAR.xml" \
  --expected-sha256 c60cc84f84168cb8f2ec7185139a423232a37a839140add5250a87694828acde \
  --output-dir "Analysis"

Outputs
-------
Globals:
  Analysis/Global_Data_Candidates.csv
  Analysis/Global_Symbol_Correlation.csv
  Analysis/Globals_Extraction.json

Strings:
  Analysis/Extracted_Strings.csv
  Analysis/Strings_Extraction.json

References:
  Analysis/Extracted_References.csv
  Analysis/External_Libraries.csv
  Analysis/Relocations.csv
  Analysis/References_Extraction.json

Safety and interpretation
-------------------------
- Source XML is read-only.
- Output directory must already exist.
- Existing output files are not overwritten unless --force is supplied.
- The output filenames intentionally avoid generic Globals.csv and Strings.csv
  names so they do not overwrite older candidate indexes.
- XML SHA-256 is checked when --expected-sha256 is supplied.
- External entity resolution is disabled.
- XML attribute values and addresses are preserved as exported.
- No game-specific meaning is inferred from a symbol name or address match.
- If string bytes cannot be mapped/read, the row is retained with a clear
  Read Status instead of invented content.
