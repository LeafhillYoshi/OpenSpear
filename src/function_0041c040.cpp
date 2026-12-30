#include <cstdint>
#include <cstring>

// The volatile access path below preserves the original function's two
// one-byte machine reads: the loop read and the mandatory final read. It is an
// implementation technique for preserving the observed memory accesses, not a
// claim that the original pointer was declared volatile.
//
// std::uint32_t preserves the original 32-bit unsigned counter arithmetic and
// modulo-2^32 decrement without signed-overflow undefined behaviour. The final
// unsigned distance is copied bit-for-bit into int; the original PE32 target and
// the native x86-64 target use a 32-bit two's-complement int representation.
// The original function symbol is retained. This native C++17 build uses
// 64-bit pointers and a different calling convention than the original
// PE32/i386 __cdecl function; it does not reproduce original 32-bit pointer
// wrapping, stack layout, or invalid-memory fault behaviour.
//
// GHIDRA: 0x0041c040 | FUN_0041c040 | STATUS: WIP
extern "C" int FUN_0041c040(char *param_1, std::int32_t param_2) {
    const volatile unsigned char *const base =
        reinterpret_cast<const volatile unsigned char *>(param_1);
    const volatile unsigned char *current = base;

    const std::uint32_t count = static_cast<std::uint32_t>(param_2);
    if (count != 0u) {
        std::uint32_t remaining = count - 1u;
        for (;;) {
            if (*current == 0) {
                break;
            }
            ++current;
            const std::uint32_t previous = remaining;
            --remaining;
            if (previous == 0u) {
                break;
            }
        }
    }

    const unsigned char final_byte = *current;
    if (final_byte != 0) {
        return param_2;
    }

    const std::uint32_t difference_bits =
        static_cast<std::uint32_t>(current - base);
    static_assert(sizeof(int) == sizeof(difference_bits),
                  "native int must be 32 bits");
    int result = 0;
    std::memcpy(&result, &difference_bits, sizeof(result));
    return result;
}
