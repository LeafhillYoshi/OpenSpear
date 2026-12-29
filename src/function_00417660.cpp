#include <cstdint>

// std::uint32_t is used only as a fixed-width 32-bit representation of the
// exported parameter datatype uint and return datatype undefined4. This is a
// width-preserving representation, not an inferred semantic datatype.
// The original function symbol is retained. This native C++17 reconstruction
// does not reproduce the original PE32/i386 __cdecl calling convention or
// stack layout.
//
// GHIDRA: 0x00417660 | FUN_00417660 | STATUS: WIP
extern "C" std::uint32_t FUN_00417660(std::uint32_t param_1,
                                      std::uint32_t param_2,
                                      std::uint32_t param_3,
                                      std::uint32_t param_4) {
    if ((param_1 <= param_3 && param_3 <= param_2) ||
        (param_1 <= param_4 && param_4 <= param_2) ||
        (param_3 <= param_1 && param_1 <= param_4) ||
        (param_3 <= param_2 && param_2 <= param_4)) {
        return 1u;
    }

    return 0u;
}
