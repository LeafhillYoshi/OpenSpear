#ifndef OPENSPEAR_SRC_STUBS_H
#define OPENSPEAR_SRC_STUBS_H

// Central header for explicitly declared unresolved function dependencies.
//
// Add a typed declaration here only when a function is required by a caller
// under reconstruction but is not yet implemented, and only after its exact
// signature has been established from Ghidra evidence. Immediately above each
// declaration, record its provenance and current status:
//
//   // GHIDRA: <address> | <original symbol> | STATUS: STUB
//
// Do not invent function names, signatures, parameters, or return types.
// Reconstructed functions belong in their own source/header files with status
// WIP or VERIFIED; this header is strictly for unresolved STUB declarations.
// An implemented function must not be presented as or replaced by a stub.

#endif  // OPENSPEAR_SRC_STUBS_H
