// Project build/test-harness entry point.
// This is not the original game's reconstructed entry point. It exercises the
// single authorized reconstructed function for deterministic verification and
// contains no reconstructed game engine logic.

#include "stubs.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" std::uint32_t FUN_0041e980(std::uint32_t param_1);

namespace {

struct TestCase {
    const char* id;
    std::uint32_t input;
    std::uint32_t expected;
};

// Expected results come from the verified Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 9669-9684) and assembly
// (GhidraExport/ROGUESPEAR.txt lines 104375-104441; 0x0041e980-0x0041e9de).
constexpr TestCase kTests[] = {
    {"T-01 explicit case", 0x000003a4u, 0x00000411u},
    {"T-02 explicit case", 0x000003a8u, 0x00000804u},
    {"T-03 explicit case", 0x000003b5u, 0x00000412u},
    {"T-04 explicit case", 0x000003b6u, 0x00000404u},

    {"T-05 neighbor of 0x3a4", 0x000003a3u, 0x00000000u},
    {"T-06 neighbor of 0x3a4", 0x000003a5u, 0x00000000u},
    {"T-07 neighbor of 0x3a8", 0x000003a7u, 0x00000000u},
    {"T-08 neighbor of 0x3a8", 0x000003a9u, 0x00000000u},
    {"T-09 neighbor of 0x3b5", 0x000003b4u, 0x00000000u},
    {"T-10 neighbor of 0x3b5", 0x000003b6u, 0x00000404u},
    {"T-11 neighbor of 0x3b6", 0x000003b5u, 0x00000412u},
    {"T-12 neighbor of 0x3b6", 0x000003b7u, 0x00000000u},

    {"T-13 inside interval non-case", 0x000003a6u, 0x00000000u},
    {"T-14 inside interval non-case", 0x000003aau, 0x00000000u},
    {"T-15 inside interval non-case", 0x000003abu, 0x00000000u},
    {"T-16 inside interval non-case", 0x000003acu, 0x00000000u},
    {"T-17 inside interval non-case", 0x000003adu, 0x00000000u},
    {"T-18 inside interval non-case", 0x000003aeu, 0x00000000u},
    {"T-19 inside interval non-case", 0x000003afu, 0x00000000u},
    {"T-20 inside interval non-case", 0x000003b0u, 0x00000000u},
    {"T-21 inside interval non-case", 0x000003b1u, 0x00000000u},
    {"T-22 inside interval non-case", 0x000003b2u, 0x00000000u},
    {"T-23 inside interval non-case", 0x000003b3u, 0x00000000u},

    {"T-24 zero", 0x00000000u, 0x00000000u},
    {"T-25 one", 0x00000001u, 0x00000000u},
    {"T-26 low representative", 0x00000100u, 0x00000000u},
    {"T-27 just below interval", 0x000003a2u, 0x00000000u},
    {"T-28 just above interval", 0x000003b8u, 0x00000000u},
    {"T-29 representative outside", 0x00001000u, 0x00000000u},
    {"T-30 signed-max bit pattern", 0x7fffffffu, 0x00000000u},
    {"T-31 high-bit representative", 0x80000000u, 0x00000000u},
    {"T-32 high representative", 0xfffffffeu, 0x00000000u},
    {"T-33 all bits set", 0xffffffffu, 0x00000000u},
};

}  // namespace

int main() {
    std::size_t passed = 0;
    std::size_t failed = 0;
    const std::size_t total = sizeof(kTests) / sizeof(kTests[0]);

    for (const TestCase& test : kTests) {
        const std::uint32_t actual = FUN_0041e980(test.input);
        const bool ok = actual == test.expected;
        if (ok) {
            ++passed;
        } else {
            ++failed;
        }
        std::printf("%s %s input=0x%08llX expected=0x%08llX actual=0x%08llX\n",
                    ok ? "PASS" : "FAIL", test.id,
                    static_cast<unsigned long long>(test.input),
                    static_cast<unsigned long long>(test.expected),
                    static_cast<unsigned long long>(actual));
    }

    std::printf("Summary: %zu passed, %zu failed, %zu total\n", passed, failed,
                total);
    return failed == 0 ? 0 : 1;
}
