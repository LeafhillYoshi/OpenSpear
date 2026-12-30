#include <climits>
#include <cstdint>

static_assert(CHAR_BIT == 8,
              "FUN_00424370 requires 8-bit bytes.");
static_assert(sizeof(std::uint32_t) == 4,
              "FUN_00424370 requires a 32-bit local index width.");

// The volatile byte views preserve the original function's observed memory
// access sequence: initial source read and destination write, loop-condition
// source read, subsequent source and previous-destination reads, intermediate
// destination write, and final zero write. This is an implementation technique,
// not a claim that the original parameters were declared volatile.
//
// std::uint32_t preserves the original 32-bit index increment and the low-byte
// subtraction/XOR result without signed-overflow undefined behaviour. The
// original function symbol is retained. This native C++17 build uses 64-bit
// pointers and the native x86-64 calling convention rather than the original
// PE32/i386 __cdecl stack layout, 32-bit pointer width, and fault behaviour.
//
// GHIDRA: 0x00424370 | FUN_00424370 | STATUS: WIP
extern "C" unsigned char *FUN_00424370(unsigned char *param_1,
                                       unsigned char *param_2) {
    volatile unsigned char *const destination = param_1;
    const volatile unsigned char *const source = param_2;
    std::uint32_t index = 0u;

    const unsigned char initial_source_byte = source[0];
    destination[0] = initial_source_byte;

    while (source[index] != 0u) {
        index += 1u;

        const std::uint32_t source_value =
            static_cast<std::uint32_t>(source[index]);
        const std::uint32_t decremented = source_value - 1u;
        const std::uint32_t previous =
            static_cast<std::uint32_t>(destination[index - 1u]);
        const std::uint32_t transformed =
            static_cast<std::uint32_t>((decremented ^ previous) & 0xFFu);
        destination[index] = static_cast<unsigned char>(transformed);
    }

    destination[index] = static_cast<unsigned char>(0u);
    return param_1;
}
