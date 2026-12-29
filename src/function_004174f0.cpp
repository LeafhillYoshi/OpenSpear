#include <cstdint>

// std::uint32_t is used only as a fixed-width 32-bit representation of the
// exported parameter datatypes uint * and uint and return datatype uint. This
// is a width-preserving representation, not an inferred semantic datatype.
// The original function symbol is retained. This native C++17 reconstruction
// uses a 64-bit pointer on the native x86-64 build and does not reproduce the
// original PE32/i386 32-bit pointer width, __cdecl stack layout, or exception
// behaviour for invalid pointers.
//
// GHIDRA: 0x004174f0 | FUN_004174f0 | STATUS: WIP
extern "C" std::uint32_t FUN_004174f0(std::uint32_t *param_1,
                                      std::uint32_t param_2) {
    const std::uint32_t value = *param_1;
    if (param_2 < value) {
        return value;
    }
    return param_2;
}
