#include <climits>
#include <cstdint>
#include <cstring>

static_assert(CHAR_BIT == 8,
              "The exported 16-bit and 32-bit values require 8-bit bytes.");
static_assert(sizeof(short) == 2,
              "The exported short parameter must address 16-bit elements.");
static_assert(sizeof(std::uint16_t) == 2,
              "std::uint16_t must be exactly 16 bits.");
static_assert(sizeof(int) == 4,
              "The exported int return value must be 32 bits.");
static_assert(sizeof(std::uint32_t) == 4,
              "std::uint32_t must be exactly 32 bits.");

// The original function reads 16-bit words from param_1 until the first
// 0x0000 word and returns the number of preceding elements. Each element is
// read through a byte-addressed view into an aligned std::uint16_t with
// std::memcpy, avoiding typed-dereference alignment and strict-aliasing
// undefined behaviour.
//
// The original return calculation is the 32-bit pointer difference, followed
// by SAR EAX,1 and DEC EAX. The arithmetic below uses unsigned 32-bit
// operations to emulate those machine instructions without signed-overflow or
// negative signed-shift undefined behaviour. The bit-preserving copy into the
// 32-bit int return assumes the native x86-64 GCC ABI's two's-complement int.
// Native 64-bit pointers and calling convention do not reproduce the original
// PE32/i386 32-bit pointer width, stack layout, or invalid-pointer faults.
//
// GHIDRA: 0x0041a610 | FUN_0041a610 | STATUS: WIP
extern "C" int FUN_0041a610(short *param_1) {
    const unsigned char *const bytes =
        reinterpret_cast<const unsigned char *>(param_1);

    std::uint16_t element = 0;
    std::memcpy(&element, bytes, sizeof(element));

    std::uint32_t byte_difference = 2u;
    while (element != 0u) {
        std::memcpy(&element, bytes + byte_difference, sizeof(element));
        byte_difference += 2u;
    }

    // Emulate SAR EAX,1: logical right shift with the old sign bit copied
    // into bit 31. Then emulate DEC EAX modulo 2^32.
    const std::uint32_t shifted_bits =
        (byte_difference >> 1) | (byte_difference & 0x80000000u);
    const std::uint32_t result_bits = shifted_bits - 1u;

    int result = 0;
    std::memcpy(&result, &result_bits, sizeof(result));
    return result;
}
