// Project build/test-harness entry point.
// This is not the original game's reconstructed entry point. It exercises the
// authorized reconstructed functions for deterministic native verification and
// contains no reconstructed game engine logic.

#include "stubs.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" std::uint32_t FUN_0041e980(std::uint32_t param_1);
extern "C" std::uint32_t FUN_00417660(std::uint32_t param_1,
                                     std::uint32_t param_2,
                                     std::uint32_t param_3,
                                     std::uint32_t param_4);
extern "C" std::uint32_t FUN_004174f0(std::uint32_t *param_1,
                                     std::uint32_t param_2);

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

struct PredicateTestCase {
    const char* id;
    std::uint32_t param_1;
    std::uint32_t param_2;
    std::uint32_t param_3;
    std::uint32_t param_4;
    std::uint32_t expected;
};

// Expected results are statically derived from the Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 4832-4845) and exported assembly
// (GhidraExport/ROGUESPEAR.txt lines 85811-85842; 0x00417660-0x0041769b).
constexpr PredicateTestCase kTests00417660[] = {
    {"T-01", 0x0000000Au, 0x00000014u, 0x0000000Fu, 0x00000005u, 1u},
    {"T-02", 0x0000000Au, 0x00000014u, 0x00000019u, 0x0000000Fu, 1u},
    {"T-03", 0x0000000Fu, 0x00000005u, 0x0000000Au, 0x00000014u, 1u},
    {"T-04", 0x0000001Eu, 0x0000000Fu, 0x00000005u, 0x00000019u, 1u},
    {"T-05", 0x00000000u, 0x0000000Au, 0x00000014u, 0x0000000Au, 1u},
    {"T-06", 0x00000005u, 0x00000000u, 0x00000005u, 0x00000005u, 1u},
    {"T-07", 0xFFFFFFFFu, 0x00000005u, 0x00000005u, 0x00000005u, 1u},
    {"T-08", 0x0000000Au, 0x00000014u, 0x0000001Eu, 0x00000028u, 0u},
    {"T-09", 0x0000001Eu, 0x00000014u, 0x00000005u, 0x0000000Au, 0u},
    {"T-10", 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 1u},
    {"T-11", 0x00000007u, 0x00000007u, 0x00000007u, 0x00000007u, 1u},
    {"T-12", 0x00000000u, 0x00000009u, 0x0000000Au, 0x00000014u, 0u},
    {"T-13", 0x00000000u, 0x0000000Au, 0x0000000Au, 0x00000014u, 1u},
    {"T-14", 0x80000000u, 0x7FFFFFFFu, 0x00000000u, 0x00000000u, 0u},
    {"T-15", 0x00000000u, 0xFFFFFFFFu, 0x80000000u, 0x00000001u, 1u},
    {"T-16", 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 1u},
};

struct PointerTestCase {
    const char* id;
    std::uint32_t pointed_to;
    std::uint32_t param_2;
    std::uint32_t expected;
};

// Expected results are statically derived from the Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 4708-4718) and exported assembly
// (GhidraExport/ROGUESPEAR.txt lines 85526-85533; 0x004174f0-0x00417500).
constexpr PointerTestCase kTests004174f0[] = {
    {"T-01", 0x00000005u, 0x0000000Au, 0x0000000Au},
    {"T-02", 0x0000000Au, 0x00000005u, 0x0000000Au},
    {"T-03", 0x00000007u, 0x00000007u, 0x00000007u},
    {"T-04", 0x00000000u, 0x00000000u, 0x00000000u},
    {"T-05", 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu},
    {"T-06", 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu},
    {"T-07", 0x80000000u, 0x7FFFFFFFu, 0x80000000u},
    {"T-08", 0x7FFFFFFFu, 0x80000000u, 0x80000000u},
    {"T-09", 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu},
    {"T-10", 0xDEADBEEFu, 0xCAFEBABEu, 0xDEADBEEFu},
};

}  // namespace

int main() {
    std::size_t passed = 0;
    std::size_t failed = 0;
    const std::size_t total = sizeof(kTests) / sizeof(kTests[0]);

    std::printf("FUN_0041e980 tests:\n");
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

    std::printf("FUN_0041e980 summary: %zu passed, %zu failed, %zu total\n",
                passed, failed, total);

    std::size_t passed00417660 = 0;
    std::size_t failed00417660 = 0;
    const std::size_t total00417660 =
        sizeof(kTests00417660) / sizeof(kTests00417660[0]);

    std::printf("FUN_00417660 tests:\n");
    for (const PredicateTestCase& test : kTests00417660) {
        const std::uint32_t actual = FUN_00417660(
            test.param_1, test.param_2, test.param_3, test.param_4);
        const bool ok = actual == test.expected;
        if (ok) {
            ++passed00417660;
        } else {
            ++failed00417660;
        }
        std::printf(
            "%s %s p1=0x%08llX p2=0x%08llX p3=0x%08llX p4=0x%08llX "
            "expected=0x%08llX actual=0x%08llX\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<unsigned long long>(test.param_1),
            static_cast<unsigned long long>(test.param_2),
            static_cast<unsigned long long>(test.param_3),
            static_cast<unsigned long long>(test.param_4),
            static_cast<unsigned long long>(test.expected),
            static_cast<unsigned long long>(actual));
    }

    std::printf("FUN_00417660 summary: %zu passed, %zu failed, %zu total\n",
                passed00417660, failed00417660, total00417660);

    std::size_t passed004174f0 = 0;
    std::size_t failed004174f0 = 0;
    const std::size_t total004174f0 =
        sizeof(kTests004174f0) / sizeof(kTests004174f0[0]);

    std::printf("FUN_004174f0 tests:\n");
    for (const PointerTestCase& test : kTests004174f0) {
        std::uint32_t storage = test.pointed_to;
        const std::uint32_t actual = FUN_004174f0(&storage, test.param_2);
        const bool unchanged = storage == test.pointed_to;
        const bool ok = actual == test.expected && unchanged;
        if (ok) {
            ++passed004174f0;
        } else {
            ++failed004174f0;
        }
        std::printf(
            "%s %s *p=0x%08llX p2=0x%08llX expected=0x%08llX actual=0x%08llX "
            "*p_after=0x%08llX unchanged=%s\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<unsigned long long>(test.pointed_to),
            static_cast<unsigned long long>(test.param_2),
            static_cast<unsigned long long>(test.expected),
            static_cast<unsigned long long>(actual),
            static_cast<unsigned long long>(storage),
            unchanged ? "yes" : "no");
    }

    std::printf("FUN_004174f0 summary: %zu passed, %zu failed, %zu total\n",
                passed004174f0, failed004174f0, total004174f0);
    std::printf("Overall summary: %zu passed, %zu failed, %zu total\n",
                passed + passed00417660 + passed004174f0,
                failed + failed00417660 + failed004174f0,
                total + total00417660 + total004174f0);
    return (failed == 0 && failed00417660 == 0 && failed004174f0 == 0) ? 0 : 1;
}
