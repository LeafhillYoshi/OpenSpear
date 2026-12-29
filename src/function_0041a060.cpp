#include <cstdint>

// std::int32_t preserves the original 32-bit signed int parameter width and
// signedness. Output bytes are written through unsigned char so values above
// 0x7F retain all eight bits without implementation-defined signed-char
// conversion. The original function symbol is retained. This native C++17
// build uses 64-bit pointers and a different calling convention than the
// original PE32/i386 function; it does not reproduce original 32-bit pointer
// wrapping, __cdecl stack layout, or invalid-pointer fault behaviour.
//
// GHIDRA: 0x0041a060 | FUN_0041a060 | STATUS: WIP
extern "C" char *FUN_0041a060(char *param_1, std::int32_t param_2) {
    const std::int32_t quotient = param_2 / 10;
    unsigned char *const output = reinterpret_cast<unsigned char *>(param_1);

    output[0] = static_cast<unsigned char>(
        ((static_cast<std::uint32_t>(quotient) & 0xFFu) + 0x30u) & 0xFFu);

    const std::int32_t remainder = param_2 % 10;
    output[1] = static_cast<unsigned char>(
        ((static_cast<std::uint32_t>(remainder) & 0xFFu) + 0x30u) & 0xFFu);

    return param_1 + 2;
}
