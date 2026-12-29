#include <cstdint>

// std::uint32_t is used only as a fixed-width 32-bit representation of the
// exported undefined4 bit width; it is not an inferred semantic datatype.
// The original function symbol is retained. This native C++17 reconstruction
// does not reproduce the original PE32 calling convention or pointer ABI.
//
// GHIDRA: 0x0041e980 | FUN_0041e980 | STATUS: WIP
extern "C" std::uint32_t FUN_0041e980(std::uint32_t param_1) {
    switch (param_1) {
    case 0x3a4u:
        return 0x411u;
    default:
        return 0u;
    case 0x3a8u:
        return 0x804u;
    case 0x3b5u:
        return 0x412u;
    case 0x3b6u:
        return 0x404u;
    }
}
