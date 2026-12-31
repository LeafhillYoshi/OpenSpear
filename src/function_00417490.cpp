#include <climits>
#include <cstdint>
#include <cstring>

static_assert(CHAR_BIT == 8,
              "The exported 32-bit unsigned values require 8-bit bytes.");
static_assert(sizeof(std::uint32_t) == 4,
              "std::uint32_t must be exactly 32 bits.");

// The original function reads one 32-bit dword through param_1, compares
// param_2 with that value using unsigned 32-bit semantics, and returns true
// exactly when param_2 < *param_1. The value is labelled only by position; no
// semantic meaning is inferred for the pointed-to dword or the comparison.
//
// The original x86 MOV EAX,[ECX] read supports unaligned addresses. Using
// std::memcpy into a local std::uint32_t avoids introducing a typed-dereference
// alignment or strict-aliasing requirement while performing the single read.
// The comparison uses unsigned std::uint32_t values, so < is unsigned.
//
// The original writes a full 32-bit EAX value of 0 or 1. XML and C declare a
// bool return of size 0x1; the required native interface preserves bool, for
// which this ABI may guarantee only the Boolean return portion (AL) rather than
// clearing the upper bits of RAX. All four inspected original callers test AX.
//
// The original function unconditionally dereferences param_1 and has no null or
// validity check. The native C++17 build uses 64-bit pointers and the x86-64
// calling convention, so it does not reproduce the original PE32/i386 32-bit
// pointer width, __cdecl stack layout, or invalid-pointer fault behaviour.
//
// GHIDRA: 0x00417490 | FUN_00417490 | STATUS: WIP
extern "C" bool FUN_00417490(std::uint32_t *param_1,
                             std::uint32_t param_2) {
    std::uint32_t pointed_to = 0;
    std::memcpy(&pointed_to, param_1, sizeof(pointed_to));
    return param_2 < pointed_to;
}
