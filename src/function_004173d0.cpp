#include <climits>
#include <cstdint>
#include <cstring>

static_assert(CHAR_BIT == 8,
              "The exported 32-bit dwords require 8-bit bytes.");
static_assert(sizeof(std::uint32_t) == 4,
              "std::uint32_t must be exactly 32 bits.");
static_assert(sizeof(std::int32_t) == 4,
              "std::int32_t must be exactly 32 bits.");

// The original function accesses two consecutive 32-bit dwords through the
// single pointer param_1. The values are labelled only by position; no
// semantic meaning is inferred for either dword.
//
// First, the dword at offset 0 is read once and compared with param_2 using
// unsigned 32-bit semantics. It is overwritten with param_2 only when unsigned
// param_2 < original [param_1]. The dword at offset 4 is then read, added to
// the 32-bit bit pattern of param_3 modulo 2^32, and always written back.
//
// The original x86 32-bit MOV/CMP memory operands support unaligned addresses.
// Using byte-addressed storage and individual std::memcpy calls avoids
// introducing typed-dereference alignment or strict-aliasing requirements.
// The signed-to-unsigned conversion of param_3 is defined modulo 2^32 and
// avoids signed-overflow undefined behaviour in the addition.
//
// The original unconditionally dereferences param_1 and has no null, bounds,
// alignment, or validity checks. No volatile qualification is used because the
// two accessed dwords are distinct and each is read once in source order. The
// native C++17 build uses 64-bit pointers and the x86-64 calling convention,
// so it does not reproduce the original PE32/i386 32-bit pointer width,
// __cdecl stack layout, or invalid-pointer fault behaviour. The exported C
// interface is void; incidental residual register contents are not part of
// the return contract.
//
// GHIDRA: 0x004173d0 | FUN_004173d0 | STATUS: WIP
extern "C" void FUN_004173d0(std::uint32_t *param_1,
                             std::uint32_t param_2,
                             std::int32_t param_3) {
    unsigned char *const bytes =
        reinterpret_cast<unsigned char *>(param_1);

    std::uint32_t first = 0;
    std::memcpy(&first, bytes, sizeof(first));

    if (param_2 < first) {
        std::memcpy(bytes, &param_2, sizeof(param_2));
    }

    const std::uint32_t delta_bits =
        static_cast<std::uint32_t>(param_3);

    std::uint32_t second = 0;
    std::memcpy(&second, bytes + 4, sizeof(second));

    const std::uint32_t sum = second + delta_bits;
    std::memcpy(bytes + 4, &sum, sizeof(sum));
}
