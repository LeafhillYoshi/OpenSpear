#include <climits>
#include <cstdint>
#include <cstring>

static_assert(CHAR_BIT == 8,
              "The exported 32-bit int requires 8-bit bytes.");
static_assert(sizeof(int) == 4,
              "The exported int return/parameter width must be 32 bits.");
static_assert(sizeof(std::uint32_t) == 4,
              "std::uint32_t must be exactly 32 bits.");

// The original function performs two 32-bit dword reads from param_1 and
// returns their 32-bit modular sum in EAX. The values are labelled only by
// position; no semantic meaning is inferred.
//
// The reads use std::memcpy into std::uint32_t objects so the input is not
// subject to typed-dereference alignment or strict-aliasing requirements. The
// addition is unsigned (defined modulo 2^32), and the result bit pattern is
// copied into the 32-bit int return object with std::memcpy, avoiding
// signed-overflow undefined behaviour and out-of-range signed conversions.
// On the target x86-64 GCC ABI, int is 32-bit two's complement; the copied
// bit pattern preserves the machine result regardless of its signed value.
//
// The native C++17 build uses 64-bit pointers and the native x86-64 calling
// convention, so it does not reproduce the original PE32/i386 32-bit pointer
// width, __cdecl stack layout, or invalid-pointer fault behaviour.
//
// GHIDRA: 0x004174e0 | FUN_004174e0 | STATUS: WIP
extern "C" int FUN_004174e0(int *param_1) {
    std::uint32_t value_at_plus_4 = 0;
    std::uint32_t value_at_plus_0 = 0;

    // Original instruction order: MOV EAX,[ECX+4] then MOV EDX,[ECX].
    std::memcpy(&value_at_plus_4, param_1 + 1, sizeof(value_at_plus_4));
    std::memcpy(&value_at_plus_0, param_1, sizeof(value_at_plus_0));

    const std::uint32_t result_bits = value_at_plus_0 + value_at_plus_4;

    int result = 0;
    std::memcpy(&result, &result_bits, sizeof(result));
    return result;
}
