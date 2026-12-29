## T-002 Ghidra Export Inventory Final Report

### Function Definitions in ROGUESPEAR.c
- Total 56 function definitions identified
- Examples: `FUN_0040aae2`, `FUN_0040bf1e`, `FUN_0040e000`
- Addresses match CODE_BLOCK entries in ROGUESPEAR.xml
- Symbols follow `FUN_` naming convention with hexadecimal addresses

### ROGUESPEAR.xml Correlation
- 56 CODE_BLOCK entries found matching C function addresses
- Example: `<CODE_BLOCK START="0040aae2" END="0040aaec" />`
- Contains MEMORY_MAP and DATATYPES sections with program structure information

### ROGUESPEAR.txt Correlation
- Contains disassembly entries with addresses matching C/xml
- Example: `Headers:00400000` (DOS MZ header)
- Includes section headers (`.txt`, `.text`, `.rdata`, etc.)
- Provides low-level instruction context for C functions

### ROGUESPEAR.bytes Limitations
- PE32 Windows executable with 8 sections
- MZ signature confirmed (0x4D 0x5A)
- Cannot be inspected without PE analysis tools
- File size: 377,856 bytes

### ROGUESPEAR.gzf Handling
- Identified as Ghidra Zip File (GZF)
- Not a standard GZIP file
- Preserved as-is per Ghidra export protocol
- No further analysis attempted

### Inventory Summary
- Complete function-to-address mapping between C and XML
- Disassembly correlation between C and TXT exports
- PE file limitations documented
- GZF file preserved as archival resource

### Final Notes
- No modifications made to GhidraExport/ directory
- All findings based on file content inspection
- Report stored in project analysis directory