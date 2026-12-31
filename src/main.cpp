// Project build/test-harness entry point.
// This is not the original game's reconstructed entry point. It exercises the
// authorized reconstructed functions for deterministic native verification and
// contains no reconstructed game engine logic.

#include "stubs.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" std::uint32_t FUN_0041e980(std::uint32_t param_1);
extern "C" std::uint32_t FUN_00417660(std::uint32_t param_1,
                                     std::uint32_t param_2,
                                     std::uint32_t param_3,
                                     std::uint32_t param_4);
extern "C" std::uint32_t FUN_004174f0(std::uint32_t *param_1,
                                     std::uint32_t param_2);
extern "C" char *FUN_0041a060(char *param_1, std::int32_t param_2);
extern "C" int FUN_0041c040(char *param_1, std::int32_t param_2);
extern "C" int FUN_004174e0(int *param_1);
extern "C" int FUN_0041a610(short *param_1);
extern "C" unsigned char *FUN_00424370(unsigned char *param_1,
                                       unsigned char *param_2);
extern "C" void FUN_00420a20(char *param_1);
extern "C" bool FUN_00417490(std::uint32_t *param_1,
                             std::uint32_t param_2);
extern "C" void FUN_004173d0(std::uint32_t *param_1,
                             std::uint32_t param_2,
                             std::int32_t param_3);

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

struct TwoByteOutputTestCase {
    const char* id;
    std::int32_t param_2;
    unsigned char expected_byte_0;
    unsigned char expected_byte_1;
};

// Expected results are statically derived from the Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 6004-6010) and exported assembly
// (GhidraExport/ROGUESPEAR.txt lines 94358-94378; 0x0041a060-0x0041a093).
constexpr TwoByteOutputTestCase kTests0041a060[] = {
    {"T-01", 0, 0x30u, 0x30u},
    {"T-02", 5, 0x30u, 0x35u},
    {"T-03", 9, 0x30u, 0x39u},
    {"T-04", 10, 0x31u, 0x30u},
    {"T-05", 42, 0x34u, 0x32u},
    {"T-06", 59, 0x35u, 0x39u},
    {"T-07", 99, 0x39u, 0x39u},
    {"T-08", 100, 0x3Au, 0x30u},
    {"T-09", 255, 0x49u, 0x35u},
    {"T-10", -1, 0x30u, 0x2Fu},
    {"T-11", -10, 0x2Fu, 0x30u},
    {"T-12", -15, 0x2Fu, 0x2Bu},
    {"T-13", INT32_MIN, 0x64u, 0x28u},
    {"T-14", INT32_MAX, 0xFCu, 0x37u},
};

struct ScanTestCase {
    const char* id;
    std::int32_t param_2;
    unsigned char buffer[8];
    std::size_t length;
    std::size_t start_offset;
    int expected;
};

// Expected results are statically derived from the Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 7945-7959) and exported assembly
// (GhidraExport/ROGUESPEAR.txt lines 98601-98628; 0x0041c040-0x0041c06e).
constexpr ScanTestCase kTests0041c040[] = {
    {"T-01", 5, {0x61u, 0x62u, 0x63u, 0x00u, 0x58u, 0x59u, 0xCCu, 0xCCu},
     6, 0, 3},
    {"T-02", 3, {0x61u, 0x62u, 0x00u, 0x5Au, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     4, 0, 2},
    {"T-03", 4, {0x61u, 0x62u, 0x63u, 0x64u, 0x00u, 0xCCu, 0xCCu, 0xCCu},
     5, 0, 4},
    {"T-04", 4, {0x61u, 0x62u, 0x63u, 0x64u, 0x58u, 0xCCu, 0xCCu, 0xCCu},
     5, 0, 4},
    {"T-05", 0, {0x41u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     1, 0, 0},
    {"T-06", 0, {0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     1, 0, 0},
    {"T-07", 1, {0x41u, 0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     2, 0, 1},
    {"T-08", 1, {0x00u, 0x42u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     2, 0, 0},
    {"T-09", 4, {0x80u, 0xFFu, 0x00u, 0x5Au, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     4, 0, 2},
    {"T-10", -1, {0x61u, 0x62u, 0x00u, 0x58u, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     4, 0, 2},
    {"T-11", -15, {0x31u, 0x32u, 0x33u, 0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     4, 0, 3},
    {"T-12", INT32_MIN, {0x51u, 0x00u, 0x52u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     3, 0, 1},
    {"T-13", INT32_MAX, {0x61u, 0x00u, 0x5Au, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     3, 0, 1},
    {"T-14", 5, {0xA5u, 0x61u, 0x62u, 0x00u, 0x5Au, 0xCCu, 0xCCu, 0xCCu},
     5, 1, 2},
};

struct SumTestCase {
    const char* id;
    std::uint32_t a;
    std::uint32_t b;
    std::uint32_t expected;
};

// Expected results are statically derived from the exported 32-bit ADD
// EAX,EDX instruction (GhidraExport/ROGUESPEAR.txt lines 85510-85514;
// 0x004174e0-0x004174eb) and the Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 4700-4704). A is at param_1[0] and B is
// at param_1[1].
constexpr SumTestCase kTests004174e0[] = {
    {"T-01", 0x00000000u, 0x00000000u, 0x00000000u},
    {"T-02", 0x00000000u, 0x12345678u, 0x12345678u},
    {"T-03", 0x12345678u, 0x00000000u, 0x12345678u},
    {"T-04", 0x00000001u, 0xFFFFFFFFu, 0x00000000u},
    {"T-05", 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu},
    {"T-06", 0x7FFFFFFFu, 0x00000001u, 0x80000000u},
    {"T-07", 0x80000000u, 0xFFFFFFFFu, 0x7FFFFFFFu},
    {"T-08", 0xFFFFFFFFu, 0x00000001u, 0x00000000u},
    {"T-09", 0x7FFFFFFFu, 0x7FFFFFFFu, 0xFFFFFFFEu},
    {"T-10", 0x80000000u, 0x80000000u, 0x00000000u},
    {"T-11", 0x80000000u, 0x7FFFFFFFu, 0xFFFFFFFFu},
    {"T-12", 0xFFFFFF80u, 0x00000080u, 0x00000000u},
};

struct TerminatedWordTestCase {
    const char* id;
    const std::uint16_t* words;
    std::size_t word_count;
    int expected;
};

constexpr std::uint16_t kTest0041a610T01[] = {0x0000u};
constexpr std::uint16_t kTest0041a610T02[] = {0x0001u, 0x0000u};
constexpr std::uint16_t kTest0041a610T03[] = {
    0x0001u, 0x0002u, 0x0003u, 0x0000u};
constexpr std::uint16_t kTest0041a610T04[] = {
    0xFFFFu, 0xFFFEu, 0x8000u, 0x0000u};
constexpr std::uint16_t kTest0041a610T05[] = {0x8000u, 0x0000u};
constexpr std::uint16_t kTest0041a610T06[] = {
    0x7FFFu, 0x8000u, 0xFFFFu, 0x0001u, 0x0000u};
constexpr std::uint16_t kTest0041a610T07[] = {
    0x0001u, 0x0002u, 0x0000u, 0x7FFFu, 0x8000u, 0xFFFFu};
constexpr std::uint16_t kTest0041a610T08[] = {
    0x0000u, 0x0001u, 0xFFFFu};
constexpr std::uint16_t kTest0041a610T09[] = {
    0x0007u, 0x1234u, 0xABCDu, 0x0000u, 0x1111u};
constexpr std::uint16_t kTest0041a610T10[] = {
    0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u,
    0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu,
    0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u,
    0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu,
    0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u,
    0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu,
    0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u,
    0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu,
    0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u, 0xFFFFu, 0x0001u,
    0xFFFFu, 0x0000u};

static_assert(sizeof(kTest0041a610T10) /
                      sizeof(kTest0041a610T10[0]) ==
                  65,
              "T-10 must contain 64 nonzero words followed by one zero word.");

constexpr std::size_t k0041a610PrefixWords = 2;
constexpr std::size_t k0041a610BackingWords = 72;
static_assert(k0041a610PrefixWords +
                      sizeof(kTest0041a610T10) /
                          sizeof(kTest0041a610T10[0]) <=
                  k0041a610BackingWords,
              "The shared test backing must hold every word and trailing guard.");

// Expected results are statically derived from the exported 16-bit scan loop
// and SUB/SAR/DEC return calculation (GhidraExport/ROGUESPEAR.txt lines
// 95214-95227; 0x0041a610-0x0041a62d) and the Ghidra C decompilation
// (GhidraExport/ROGUESPEAR.c lines 6230-6242).
constexpr TerminatedWordTestCase kTests0041a610[] = {
    {"T-01", kTest0041a610T01,
     sizeof(kTest0041a610T01) / sizeof(kTest0041a610T01[0]), 0},
    {"T-02", kTest0041a610T02,
     sizeof(kTest0041a610T02) / sizeof(kTest0041a610T02[0]), 1},
    {"T-03", kTest0041a610T03,
     sizeof(kTest0041a610T03) / sizeof(kTest0041a610T03[0]), 3},
    {"T-04", kTest0041a610T04,
     sizeof(kTest0041a610T04) / sizeof(kTest0041a610T04[0]), 3},
    {"T-05", kTest0041a610T05,
     sizeof(kTest0041a610T05) / sizeof(kTest0041a610T05[0]), 1},
    {"T-06", kTest0041a610T06,
     sizeof(kTest0041a610T06) / sizeof(kTest0041a610T06[0]), 4},
    {"T-07", kTest0041a610T07,
     sizeof(kTest0041a610T07) / sizeof(kTest0041a610T07[0]), 2},
    {"T-08", kTest0041a610T08,
     sizeof(kTest0041a610T08) / sizeof(kTest0041a610T08[0]), 0},
    {"T-09", kTest0041a610T09,
     sizeof(kTest0041a610T09) / sizeof(kTest0041a610T09[0]), 3},
    {"T-10", kTest0041a610T10,
     sizeof(kTest0041a610T10) / sizeof(kTest0041a610T10[0]), 64},
};

struct ByteTransformTestCase {
    const char* id;
    unsigned char initial[12];
    std::size_t source_offset;
    std::size_t destination_offset;
    bool overlapping;
    unsigned char expected[12];
};

// Expected results are statically derived from the exported loop and byte
// operations (GhidraExport/ROGUESPEAR.c lines 14076-14091;
// GhidraExport/ROGUESPEAR.txt lines 116732-116771; 0x00424370-0x004243cf).
// T-12 is derived independently from the recurrence:
//   dst[0] = 0x80
//   dst[1] = ((0xFF - 1) & 0xFF) ^ 0x80 = 0x7E
//   dst[2] = ((0x7F - 1) & 0xFF) ^ 0x7E = 0x00
//   dst[3] = 0x00 from the final terminator write.
// T-11 includes dst[3] = ((0x64 - 1) & 0xFF) ^ 0x62 = 0x01, followed by the
// final zero at dst[4].
constexpr ByteTransformTestCase kTests00424370[] = {
    {"T-01 Empty",
     {0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu,
      0x00u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u}},
    {"T-02 Single byte",
     {0x41u, 0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x41u, 0x00u, 0xCCu, 0xCCu, 0xCCu, 0xCCu,
      0x41u, 0x00u, 0xC3u, 0xD7u, 0xE1u, 0xF4u}},
    {"T-03 Two bytes",
     {0x41u, 0x42u, 0x00u, 0xCCu, 0xCCu, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x41u, 0x42u, 0x00u, 0xCCu, 0xCCu, 0xCCu,
      0x41u, 0x00u, 0x00u, 0xD7u, 0xE1u, 0xF4u}},
    {"T-04 Three bytes",
     {0x41u, 0x42u, 0x43u, 0x00u, 0xCCu, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x41u, 0x42u, 0x43u, 0x00u, 0xCCu, 0xCCu,
      0x41u, 0x00u, 0x42u, 0x00u, 0xE1u, 0xF4u}},
    {"T-05 High-byte values",
     {0x01u, 0xFFu, 0x00u, 0xCCu, 0xCCu, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x01u, 0xFFu, 0x00u, 0xCCu, 0xCCu, 0xCCu,
      0x01u, 0xFFu, 0x00u, 0xD7u, 0xE1u, 0xF4u}},
    {"T-06 Byte boundaries",
     {0x30u, 0x7Fu, 0x80u, 0xFFu, 0x00u, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x30u, 0x7Fu, 0x80u, 0xFFu, 0x00u, 0xCCu,
      0x30u, 0x4Eu, 0x31u, 0xCFu, 0x00u, 0xF4u}},
    {"T-07 Longer input",
     {0x10u, 0x20u, 0x30u, 0x40u, 0x00u, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x10u, 0x20u, 0x30u, 0x40u, 0x00u, 0xCCu,
      0x10u, 0x0Fu, 0x20u, 0x1Fu, 0x00u, 0xF4u}},
    {"T-08 Exact alias",
     {0x01u, 0x02u, 0x03u, 0x00u, 0xCCu, 0xCCu,
      0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     0, 0, true,
     {0x01u, 0x00u, 0x03u, 0x00u, 0xCCu, 0xCCu,
      0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu}},
    {"T-09 Backward overlap",
     {0xA5u, 0x41u, 0x42u, 0x43u, 0x00u, 0xCCu,
      0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     1, 0, true,
     {0x41u, 0x00u, 0x42u, 0x00u, 0x00u, 0xCCu,
      0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu}},
    {"T-10 Destination at source+2",
     {0x41u, 0x42u, 0x43u, 0x00u, 0xA5u, 0xCCu,
      0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu},
     0, 2, true,
     {0x41u, 0x42u, 0x41u, 0x00u, 0x40u, 0x00u,
      0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu, 0xCCu}},
    {"T-11 Distinct-buffer guard test",
     {0x61u, 0x62u, 0x63u, 0x64u, 0x00u, 0xD7u,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0x3Cu},
     0, 6, false,
     {0x61u, 0x62u, 0x63u, 0x64u, 0x00u, 0xD7u,
      0x61u, 0x00u, 0x62u, 0x01u, 0x00u, 0x3Cu}},
    {"T-12 High-bit transformation",
     {0x80u, 0xFFu, 0x7Fu, 0x00u, 0xCCu, 0xCCu,
      0xA5u, 0x5Au, 0xC3u, 0xD7u, 0xE1u, 0xF4u},
     0, 6, false,
     {0x80u, 0xFFu, 0x7Fu, 0x00u, 0xCCu, 0xCCu,
      0x80u, 0x7Eu, 0x00u, 0x00u, 0xE1u, 0xF4u}},
};

constexpr std::size_t k00420a20PrefixBytes = 4;
constexpr std::size_t k00420a20PayloadCapacity = 12;
constexpr std::size_t k00420a20BackingSize = 24;
constexpr unsigned char k00420a20GuardBytes[k00420a20BackingSize] = {
    0xD1u, 0xC2u, 0xB3u, 0xA4u, 0xE5u, 0xF6u, 0x87u, 0x98u,
    0xA9u, 0xBAu, 0xCBu, 0xDCu, 0xEDu, 0xFEu, 0x0Fu, 0x10u,
    0x21u, 0x32u, 0x43u, 0x54u, 0x65u, 0x76u, 0x87u, 0x98u};

struct GuardedRewriteTestCase {
    const char* id;
    unsigned char input[k00420a20PayloadCapacity];
    unsigned char expected[k00420a20PayloadCapacity];
    std::size_t payload_length;
    std::size_t original_first_nul;
};

// Expected results are statically derived from the exported instruction
// sequence (GhidraExport/ROGUESPEAR.txt lines 108374-108410;
// 0x00420a20-0x00420a52) and C decompilation
// (GhidraExport/ROGUESPEAR.c lines 11239-11267). Each payload is placed after
// a four-byte pre-guard and followed by untouched post-guard bytes in a
// writable 24-byte backing array.
constexpr GuardedRewriteTestCase kTests00420a20[] = {
    {"T-01", {0x00u}, {0x00u}, 1, 0},
    {"T-02", {0x41u, 0x42u, 0x00u}, {0x41u, 0x42u, 0x00u}, 3, 2},
    {"T-03",
     {0x2Fu, 0x30u, 0x39u, 0x3Au, 0x3Cu, 0x7Fu,
      0x80u, 0xFFu, 0x01u, 0x41u, 0x00u},
     {0x2Fu, 0x00u, 0x09u, 0x3Au, 0x3Cu, 0x7Fu,
      0x80u, 0xFFu, 0x01u, 0x41u, 0x00u},
     11, 10},
    {"T-04",
     {0x41u, 0x00u, 0x30u, 0x3Bu, 0x42u, 0x00u},
     {0x41u, 0x00u, 0x30u, 0x3Bu, 0x42u, 0x00u},
     6, 1},
    {"T-05",
     {0x3Bu, 0x3Bu, 0x41u, 0x3Bu, 0x42u, 0x3Bu, 0x3Bu, 0x00u},
     {0x41u, 0x42u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u},
     8, 7},
    {"T-06", {0x3Bu, 0x30u, 0x41u, 0x00u},
     {0x00u, 0x41u, 0x00u, 0x00u}, 4, 3},
    {"T-07", {0x41u, 0x3Bu, 0x42u, 0x00u},
     {0x41u, 0x42u, 0x00u, 0x00u}, 4, 3},
    {"T-08", {0x30u, 0x39u, 0x00u},
     {0x00u, 0x09u, 0x00u}, 3, 2},
    {"T-09", {0x30u, 0x3Bu, 0x41u, 0x00u},
     {0x00u, 0x41u, 0x00u, 0x00u}, 4, 3},
    {"T-10", {0x30u, 0x30u, 0x39u, 0x00u},
     {0x00u, 0x00u, 0x09u, 0x00u}, 4, 3},
    {"T-11", {0x41u, 0x30u, 0x00u},
     {0x41u, 0x00u, 0x00u}, 3, 2},
    {"T-12",
     {0x2Fu, 0x3Au, 0x3Cu, 0x7Fu, 0x80u, 0xFFu, 0x01u, 0x41u, 0x00u},
     {0x2Fu, 0x3Au, 0x3Cu, 0x7Fu, 0x80u, 0xFFu, 0x01u, 0x41u, 0x00u},
     9, 8},
};

struct BranchCoverageCase {
    const char* branch;
    const char* taken_id;
    const char* not_taken_id;
};

// Static branch-outcome mapping derived from the test vectors and the
// exported conditional-branch instructions.
constexpr BranchCoverageCase kBranchCoverage00420a20[] = {
    {"00420a28 JZ", "T-01", "T-02"},
    {"00420a2c JL", "T-03", "T-08"},
    {"00420a30 JG", "T-03", "T-08"},
    {"00420a3b JNZ", "T-02", "T-02"},
    {"00420a40 JNZ", "T-02", "T-05"},
    {"00420a4f JNZ", "T-06", "T-06"},
};

struct ComparisonTestCase {
    const char* id;
    std::uint32_t pointed_to;
    std::uint32_t param_2;
    bool expected;
};

// Expected results are statically derived from the exported instruction
// sequence (GhidraExport/ROGUESPEAR.txt lines 85450-85455;
// 0x00417490-0x0041749e) and C decompilation
// (GhidraExport/ROGUESPEAR.c lines 4664-4668). Each call receives the address
// of the middle element of a three-element guarded storage array.
constexpr ComparisonTestCase kTests00417490[] = {
    {"T-01", 0x00000000u, 0x00000000u, false},
    {"T-02", 0x00000000u, 0x00000001u, false},
    {"T-03", 0x00000001u, 0x00000000u, true},
    {"T-04", 0x00000001u, 0x00000001u, false},
    {"T-05", 0x0000000Au, 0x00000005u, true},
    {"T-06", 0x0000000Au, 0x00000009u, true},
    {"T-07", 0x0000000Au, 0x0000000Au, false},
    {"T-08", 0x0000000Au, 0x0000000Bu, false},
    {"T-09", 0x7FFFFFFFu, 0x7FFFFFFEu, true},
    {"T-10", 0x7FFFFFFFu, 0x7FFFFFFFu, false},
    {"T-11", 0x7FFFFFFFu, 0x80000000u, false},
    {"T-12", 0x80000000u, 0x7FFFFFFFu, true},
    {"T-13", 0x80000000u, 0x80000000u, false},
    {"T-14", 0x80000000u, 0x80000001u, false},
    {"T-15", 0xFFFFFFFEu, 0xFFFFFFFFu, false},
    {"T-16", 0xFFFFFFFFu, 0xFFFFFFFEu, true},
    {"T-17", 0xFFFFFFFFu, 0xFFFFFFFFu, false},
    {"T-18", 0xFFFFFFFFu, 0x00000000u, true},
    {"T-19", 0x00000000u, 0xFFFFFFFFu, false},
};

struct TwoDwordUpdateTestCase {
    const char* id;
    std::uint32_t initial_first;
    std::uint32_t initial_second;
    std::uint32_t param_2;
    std::int32_t param_3;
    std::uint32_t expected_first;
    std::uint32_t expected_second;
};

// Expected results are statically derived from the exported instruction
// sequence (GhidraExport/ROGUESPEAR.txt lines 85320-85335;
// 0x004173d0-0x004173ea) and C decompilation
// (GhidraExport/ROGUESPEAR.c lines 4599-4607). Each call receives
// &storage[1] for a four-element guarded array
// {pre_guard, dword0, dword1, post_guard}.
constexpr TwoDwordUpdateTestCase kTests004173d0[] = {
    {"T-01", 0x00000000u, 0x00000000u, 0x00000000u, 0,
     0x00000000u, 0x00000000u},
    {"T-02", 0x00000000u, 0x00000001u, 0x00000001u, 0,
     0x00000000u, 0x00000001u},
    {"T-03", 0x00000001u, 0x00000000u, 0x00000000u, 0,
     0x00000000u, 0x00000000u},
    {"T-04", 0x00000005u, 0x00000007u, 0x00000003u, 2,
     0x00000003u, 0x00000009u},
    {"T-05", 0x00000005u, 0x00000007u, 0x00000005u, 2,
     0x00000005u, 0x00000009u},
    {"T-06", 0x00000005u, 0x00000007u, 0x00000006u, 2,
     0x00000005u, 0x00000009u},
    {"T-07", 0x7FFFFFFFu, 0x00000001u, 0x7FFFFFFEu, 1,
     0x7FFFFFFEu, 0x00000002u},
    {"T-08", 0x7FFFFFFFu, 0x00000000u, 0x80000000u, 1,
     0x7FFFFFFFu, 0x00000001u},
    {"T-09", 0x80000000u, 0xFFFFFFFEu, 0x7FFFFFFFu, 1,
     0x7FFFFFFFu, 0xFFFFFFFFu},
    {"T-10", 0x80000000u, 0x00000000u, 0x80000000u, 0,
     0x80000000u, 0x00000000u},
    {"T-11", 0x80000000u, 0x00000000u, 0x00000000u, -1,
     0x00000000u, 0xFFFFFFFFu},
    {"T-12", 0xFFFFFFFFu, 0x00000001u, 0xFFFFFFFEu, -1,
     0xFFFFFFFEu, 0x00000000u},
    {"T-13", 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 1,
     0xFFFFFFFFu, 0x00000000u},
    {"T-14", 0xFFFFFFFFu, 0xFFFFFFFEu, 0x00000000u, 2,
     0x00000000u, 0x00000000u},
    {"T-15", 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 1,
     0x00000000u, 0x00000001u},
    {"T-16", 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 1,
     0x00000000u, 0x00000000u},
    {"T-17", 0xFFFFFFFFu, 0x00000064u, 0x80000000u, -10,
     0x80000000u, 0x0000005Au},
    {"T-18", 0x0000000Au, 0xF0000000u, 0x0000000Au, 536870912,
     0x0000000Au, 0x10000000u},
    {"T-19", 0x0000000Au, 0x00000005u, 0x00000009u, -1,
     0x00000009u, 0x00000004u},
    {"T-20", 0x7FFFFFFEu, 0x00000000u, 0x7FFFFFFFu, (-2147483647 - 1),
     0x7FFFFFFEu, 0x80000000u},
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

    std::size_t passed0041a060 = 0;
    std::size_t failed0041a060 = 0;
    const std::size_t total0041a060 =
        (sizeof(kTests0041a060) / sizeof(kTests0041a060[0])) + 2;

    std::printf("FUN_0041a060 tests:\n");
    for (const TwoByteOutputTestCase& test : kTests0041a060) {
        unsigned char buffer[4] = {0xA5u, 0x5Au, 0xC3u, 0xDDu};
        char* const expected_return =
            reinterpret_cast<char*>(&buffer[3]);
        const char* const actual_return =
            FUN_0041a060(reinterpret_cast<char*>(&buffer[1]), test.param_2);
        const bool ok = buffer[0] == 0xA5u &&
                        buffer[1] == test.expected_byte_0 &&
                        buffer[2] == test.expected_byte_1 &&
                        buffer[3] == 0xDDu &&
                        actual_return == expected_return;
        if (ok) {
            ++passed0041a060;
        } else {
            ++failed0041a060;
        }
        std::printf(
            "%s %s p2=%lld expected=0x%02X,0x%02X actual=0x%02X,0x%02X "
            "guard_bytes=%s return_offset=%td\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<long long>(test.param_2),
            static_cast<unsigned int>(test.expected_byte_0),
            static_cast<unsigned int>(test.expected_byte_1),
            static_cast<unsigned int>(buffer[1]),
            static_cast<unsigned int>(buffer[2]),
            (buffer[0] == 0xA5u && buffer[3] == 0xDDu) ? "unchanged"
                                                        : "modified",
            actual_return - reinterpret_cast<char*>(&buffer[1]));
    }

    unsigned char guard_buffer[5] = {0xA5u, 0x5Au, 0xC3u, 0xCCu, 0xDDu};
    char* const guard_expected_return =
        reinterpret_cast<char*>(&guard_buffer[3]);
    const char* const guard_actual_return =
        FUN_0041a060(reinterpret_cast<char*>(&guard_buffer[1]), 42);
    const unsigned char guard_expected[5] =
        {0xA5u, 0x34u, 0x32u, 0xCCu, 0xDDu};
    bool guard_ok = true;
    for (std::size_t i = 0; i < 5; ++i) {
        guard_ok = guard_ok && guard_buffer[i] == guard_expected[i];
    }
    guard_ok = guard_ok && guard_actual_return == guard_expected_return;
    if (guard_ok) {
        ++passed0041a060;
    } else {
        ++failed0041a060;
    }
    std::printf(
        "%s T-15 buffer=0x%02X,0x%02X,0x%02X,0x%02X,0x%02X "
        "expected=0xA5,0x34,0x32,0xCC,0xDD return_offset=%td\n",
        guard_ok ? "PASS" : "FAIL",
        static_cast<unsigned int>(guard_buffer[0]),
        static_cast<unsigned int>(guard_buffer[1]),
        static_cast<unsigned int>(guard_buffer[2]),
        static_cast<unsigned int>(guard_buffer[3]),
        static_cast<unsigned int>(guard_buffer[4]),
        guard_actual_return - reinterpret_cast<char*>(&guard_buffer[1]));

    unsigned char chain_buffer[6] = {0xA5u, 0x5Au, 0x5Au,
                                     0x5Au, 0x5Au, 0xDDu};
    char* const first_chain_return =
        FUN_0041a060(reinterpret_cast<char*>(&chain_buffer[1]), 7);
    const bool first_chain_ok =
        first_chain_return == reinterpret_cast<char*>(&chain_buffer[3]) &&
        chain_buffer[1] == 0x30u && chain_buffer[2] == 0x37u;
    char* const second_chain_return = FUN_0041a060(first_chain_return, 59);
    const bool second_chain_ok =
        second_chain_return == reinterpret_cast<char*>(&chain_buffer[5]) &&
        chain_buffer[3] == 0x35u && chain_buffer[4] == 0x39u;
    const bool chain_ok = first_chain_ok && second_chain_ok &&
                          chain_buffer[0] == 0xA5u &&
                          chain_buffer[5] == 0xDDu;
    if (chain_ok) {
        ++passed0041a060;
    } else {
        ++failed0041a060;
    }
    std::printf(
        "%s T-16 bytes=0x%02X,0x%02X,0x%02X,0x%02X "
        "expected=0x30,0x37,0x35,0x39 second_return_offset=%td\n",
        chain_ok ? "PASS" : "FAIL",
        static_cast<unsigned int>(chain_buffer[1]),
        static_cast<unsigned int>(chain_buffer[2]),
        static_cast<unsigned int>(chain_buffer[3]),
        static_cast<unsigned int>(chain_buffer[4]),
        second_chain_return - reinterpret_cast<char*>(&chain_buffer[1]));

    std::printf("FUN_0041a060 summary: %zu passed, %zu failed, %zu total\n",
                passed0041a060, failed0041a060, total0041a060);

    std::size_t passed0041c040 = 0;
    std::size_t failed0041c040 = 0;
    const std::size_t total0041c040 =
        sizeof(kTests0041c040) / sizeof(kTests0041c040[0]);

    std::printf("FUN_0041c040 tests:\n");
    for (const ScanTestCase& test : kTests0041c040) {
        unsigned char backing[8];
        for (std::size_t i = 0; i < 8; ++i) {
            backing[i] = test.buffer[i];
        }
        const unsigned char saved[8] = {
            test.buffer[0], test.buffer[1], test.buffer[2], test.buffer[3],
            test.buffer[4], test.buffer[5], test.buffer[6], test.buffer[7]};
        unsigned char other_storage[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
        const unsigned char other_saved[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
        const int actual = FUN_0041c040(
            reinterpret_cast<char*>(&backing[test.start_offset]), test.param_2);
        bool buffer_unchanged = true;
        for (std::size_t i = 0; i < 8; ++i) {
            buffer_unchanged = buffer_unchanged && backing[i] == saved[i];
        }
        bool other_unchanged = true;
        for (std::size_t i = 0; i < 4; ++i) {
            other_unchanged =
                other_unchanged && other_storage[i] == other_saved[i];
        }
        const bool ok =
            actual == test.expected && buffer_unchanged && other_unchanged;
        if (ok) {
            ++passed0041c040;
        } else {
            ++failed0041c040;
        }
        std::printf(
            "%s %s p2=%lld expected=%d actual=%d len=%zu "
            "buffer_unchanged=%s other_storage=%s\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<long long>(test.param_2),
            test.expected, actual, test.length,
            buffer_unchanged ? "yes" : "no",
            other_unchanged ? "yes" : "no");
    }

    std::printf("FUN_0041c040 summary: %zu passed, %zu failed, %zu total\n",
                passed0041c040, failed0041c040, total0041c040);

    std::size_t passed004174e0 = 0;
    std::size_t failed004174e0 = 0;
    const std::size_t total004174e0 =
        sizeof(kTests004174e0) / sizeof(kTests004174e0[0]);

    std::printf("FUN_004174e0 tests:\n");
    for (const SumTestCase& test : kTests004174e0) {
        std::uint32_t buffer[6] = {
            0xA5A5A5A5u, 0xDEADBEEFu, test.a, test.b,
            0xCAFEBABEu, 0x5A5A5A5Au};
        const std::uint32_t buffer_saved[6] = {
            0xA5A5A5A5u, 0xDEADBEEFu, test.a, test.b,
            0xCAFEBABEu, 0x5A5A5A5Au};
        std::uint32_t other_storage[2] = {0x11223344u, 0x55667788u};
        const std::uint32_t other_saved[2] = {0x11223344u, 0x55667788u};
        const int actual_result =
            FUN_004174e0(reinterpret_cast<int*>(&buffer[2]));
        std::uint32_t actual_bits = 0;
        std::memcpy(&actual_bits, &actual_result, sizeof(actual_bits));
        bool buffer_unchanged = true;
        for (std::size_t i = 0; i < 6; ++i) {
            buffer_unchanged =
                buffer_unchanged && buffer[i] == buffer_saved[i];
        }
        bool other_unchanged = true;
        for (std::size_t i = 0; i < 2; ++i) {
            other_unchanged =
                other_unchanged && other_storage[i] == other_saved[i];
        }
        const bool ok = actual_bits == test.expected && buffer_unchanged &&
                        other_unchanged;
        if (ok) {
            ++passed004174e0;
        } else {
            ++failed004174e0;
        }
        std::printf(
            "%s %s A=0x%08llX B=0x%08llX expected=0x%08llX "
            "actual=0x%08llX buffer_unchanged=%s other_storage=%s\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<unsigned long long>(test.a),
            static_cast<unsigned long long>(test.b),
            static_cast<unsigned long long>(test.expected),
            static_cast<unsigned long long>(actual_bits),
            buffer_unchanged ? "yes" : "no",
            other_unchanged ? "yes" : "no");
    }

    std::printf("FUN_004174e0 summary: %zu passed, %zu failed, %zu total\n",
                passed004174e0, failed004174e0, total004174e0);

    std::size_t passed0041a610 = 0;
    std::size_t failed0041a610 = 0;
    const std::size_t total0041a610 =
        sizeof(kTests0041a610) / sizeof(kTests0041a610[0]);

    std::printf("FUN_0041a610 tests:\n");
    for (const TerminatedWordTestCase& test : kTests0041a610) {
        alignas(short) std::uint16_t backing[k0041a610BackingWords];
        alignas(short) std::uint16_t saved_backing[k0041a610BackingWords];
        for (std::size_t i = 0; i < k0041a610BackingWords; ++i) {
            backing[i] = static_cast<std::uint16_t>(0xA500u + i);
        }
        for (std::size_t i = 0; i < test.word_count; ++i) {
            backing[k0041a610PrefixWords + i] = test.words[i];
        }
        for (std::size_t i = 0; i < k0041a610BackingWords; ++i) {
            saved_backing[i] = backing[i];
        }

        std::uint16_t other_storage[4] = {
            0xDEADu, 0xBEEFu, 0xCAFEu, 0xF00Du};
        const std::uint16_t saved_other_storage[4] = {
            0xDEADu, 0xBEEFu, 0xCAFEu, 0xF00Du};

        const int actual = FUN_0041a610(reinterpret_cast<short*>(
            &backing[k0041a610PrefixWords]));

        bool input_unchanged = true;
        for (std::size_t i = 0; i < test.word_count; ++i) {
            input_unchanged =
                input_unchanged &&
                backing[k0041a610PrefixWords + i] == test.words[i];
        }
        bool guards_unchanged = true;
        for (std::size_t i = 0; i < k0041a610PrefixWords; ++i) {
            guards_unchanged =
                guards_unchanged && backing[i] == saved_backing[i];
        }
        for (std::size_t i = k0041a610PrefixWords + test.word_count;
             i < k0041a610BackingWords; ++i) {
            guards_unchanged =
                guards_unchanged && backing[i] == saved_backing[i];
        }
        bool other_unchanged = true;
        for (std::size_t i = 0; i < 4; ++i) {
            other_unchanged =
                other_unchanged && other_storage[i] == saved_other_storage[i];
        }

        const bool ok = actual == test.expected && input_unchanged &&
                        guards_unchanged && other_unchanged;
        if (ok) {
            ++passed0041a610;
        } else {
            ++failed0041a610;
        }
        std::printf(
            "%s %s words=%zu expected=%d actual=%d input_unchanged=%s "
            "guards_unchanged=%s other_storage=%s\n",
            ok ? "PASS" : "FAIL", test.id, test.word_count, test.expected,
            actual, input_unchanged ? "yes" : "no",
            guards_unchanged ? "yes" : "no",
            other_unchanged ? "yes" : "no");
    }

    std::printf("FUN_0041a610 summary: %zu passed, %zu failed, %zu total\n",
                passed0041a610, failed0041a610, total0041a610);

    std::size_t passed00424370 = 0;
    std::size_t failed00424370 = 0;
    const std::size_t total00424370 =
        sizeof(kTests00424370) / sizeof(kTests00424370[0]);

    std::printf("FUN_00424370 tests:\n");
    for (const ByteTransformTestCase& test : kTests00424370) {
        unsigned char buffer[12];
        for (std::size_t i = 0; i < 12; ++i) {
            buffer[i] = test.initial[i];
        }
        unsigned char other_storage[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
        const unsigned char other_saved[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};

        unsigned char* const destination = &buffer[test.destination_offset];
        unsigned char* const source = &buffer[test.source_offset];
        unsigned char* const actual_return = FUN_00424370(destination, source);

        bool bytes_match = true;
        for (std::size_t i = 0; i < 12; ++i) {
            bytes_match = bytes_match && buffer[i] == test.expected[i];
        }
        bool other_unchanged = true;
        for (std::size_t i = 0; i < 4; ++i) {
            other_unchanged =
                other_unchanged && other_storage[i] == other_saved[i];
        }
        const bool return_exact = actual_return == destination;
        const bool ok = bytes_match && other_unchanged && return_exact;
        if (ok) {
            ++passed00424370;
        } else {
            ++failed00424370;
        }
        std::printf(
            "%s %s src_off=%zu dst_off=%zu overlapping=%s return_exact=%s "
            "other_storage=%s buffer=",
            ok ? "PASS" : "FAIL", test.id, test.source_offset,
            test.destination_offset, test.overlapping ? "yes" : "no",
            return_exact ? "yes" : "no",
            other_unchanged ? "unchanged" : "modified");
        for (std::size_t i = 0; i < 12; ++i) {
            std::printf("%02X%s", static_cast<unsigned int>(buffer[i]),
                        i + 1u < 12u ? "," : "");
        }
        std::printf(" expected=");
        for (std::size_t i = 0; i < 12; ++i) {
            std::printf("%02X%s", static_cast<unsigned int>(test.expected[i]),
                        i + 1u < 12u ? "," : "");
        }
        std::printf("\n");
    }

    std::printf("FUN_00424370 summary: %zu passed, %zu failed, %zu total\n",
                passed00424370, failed00424370, total00424370);

    std::size_t passed00420a20 = 0;
    std::size_t failed00420a20 = 0;
    const std::size_t total00420a20 =
        sizeof(kTests00420a20) / sizeof(kTests00420a20[0]);

    std::printf("FUN_00420a20 tests:\n");
    for (const GuardedRewriteTestCase& test : kTests00420a20) {
        unsigned char backing[k00420a20BackingSize];
        unsigned char saved_backing[k00420a20BackingSize];
        for (std::size_t i = 0; i < k00420a20BackingSize; ++i) {
            backing[i] = k00420a20GuardBytes[i];
        }
        for (std::size_t i = 0; i < test.payload_length; ++i) {
            backing[k00420a20PrefixBytes + i] = test.input[i];
        }
        for (std::size_t i = 0; i < k00420a20BackingSize; ++i) {
            saved_backing[i] = backing[i];
        }
        unsigned char other_storage[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
        const unsigned char other_saved[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};

        FUN_00420a20(reinterpret_cast<char *>(
            &backing[k00420a20PrefixBytes]));

        bool payload_match = true;
        for (std::size_t i = 0; i < test.payload_length; ++i) {
            payload_match =
                payload_match &&
                backing[k00420a20PrefixBytes + i] == test.expected[i];
        }
        bool pre_guard_unchanged = true;
        for (std::size_t i = 0; i < k00420a20PrefixBytes; ++i) {
            pre_guard_unchanged =
                pre_guard_unchanged && backing[i] == saved_backing[i];
        }
        bool post_guard_unchanged = true;
        for (std::size_t i = k00420a20PrefixBytes + test.payload_length;
             i < k00420a20BackingSize; ++i) {
            post_guard_unchanged =
                post_guard_unchanged && backing[i] == saved_backing[i];
        }
        bool after_first_nul_unchanged = true;
        for (std::size_t i =
                 k00420a20PrefixBytes + test.original_first_nul + 1;
             i < k00420a20BackingSize; ++i) {
            after_first_nul_unchanged =
                after_first_nul_unchanged && backing[i] == saved_backing[i];
        }
        bool other_unchanged = true;
        for (std::size_t i = 0; i < 4; ++i) {
            other_unchanged =
                other_unchanged && other_storage[i] == other_saved[i];
        }

        const bool ok = payload_match && pre_guard_unchanged &&
                        post_guard_unchanged &&
                        after_first_nul_unchanged && other_unchanged;
        if (ok) {
            ++passed00420a20;
        } else {
            ++failed00420a20;
        }
        std::printf(
            "%s %s payload_len=%zu first_nul=%zu payload_match=%s "
            "pre_guard=%s post_guard=%s after_first_nul=%s "
            "other_storage=%s payload=",
            ok ? "PASS" : "FAIL", test.id, test.payload_length,
            test.original_first_nul, payload_match ? "yes" : "no",
            pre_guard_unchanged ? "unchanged" : "modified",
            post_guard_unchanged ? "unchanged" : "modified",
            after_first_nul_unchanged ? "unchanged" : "modified",
            other_unchanged ? "unchanged" : "modified");
        for (std::size_t i = 0; i < test.payload_length; ++i) {
            std::printf(
                "%02X%s",
                static_cast<unsigned int>(
                    backing[k00420a20PrefixBytes + i]),
                i + 1u < test.payload_length ? "," : "");
        }
        std::printf(" expected=");
        for (std::size_t i = 0; i < test.payload_length; ++i) {
            std::printf(
                "%02X%s", static_cast<unsigned int>(test.expected[i]),
                i + 1u < test.payload_length ? "," : "");
        }
        std::printf("\n");
    }

    std::printf("FUN_00420a20 summary: %zu passed, %zu failed, %zu total\n",
                passed00420a20, failed00420a20, total00420a20);
    std::printf("FUN_00420a20 branch coverage evidence:\n");
    for (const BranchCoverageCase& coverage : kBranchCoverage00420a20) {
        std::printf("  %s taken=%s not_taken=%s\n", coverage.branch,
                    coverage.taken_id, coverage.not_taken_id);
    }

    std::size_t passed00417490 = 0;
    std::size_t failed00417490 = 0;
    const std::size_t total00417490 =
        sizeof(kTests00417490) / sizeof(kTests00417490[0]);

    std::printf("FUN_00417490 tests:\n");
    for (const ComparisonTestCase& test : kTests00417490) {
        std::uint32_t storage[3] = {
            0xA5A5A5A5u, test.pointed_to, 0x5A5A5A5Au};
        const std::uint32_t saved_storage[3] = {
            storage[0], storage[1], storage[2]};
        const bool actual = FUN_00417490(&storage[1], test.param_2);
        const bool return_ok = actual == test.expected;
        const bool pre_guard_unchanged = storage[0] == saved_storage[0];
        const bool target_unchanged = storage[1] == saved_storage[1];
        const bool post_guard_unchanged = storage[2] == saved_storage[2];
        const bool ok = return_ok && pre_guard_unchanged &&
                        target_unchanged && post_guard_unchanged;
        if (ok) {
            ++passed00417490;
        } else {
            ++failed00417490;
        }
        std::printf(
            "%s %s *p=0x%08llX p2=0x%08llX expected=%d actual=%d "
            "pre_guard=%s target=%s post_guard=%s\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<unsigned long long>(test.pointed_to),
            static_cast<unsigned long long>(test.param_2),
            test.expected ? 1 : 0, actual ? 1 : 0,
            pre_guard_unchanged ? "unchanged" : "modified",
            target_unchanged ? "unchanged" : "modified",
            post_guard_unchanged ? "unchanged" : "modified");
    }

    std::printf("FUN_00417490 summary: %zu passed, %zu failed, %zu total\n",
                passed00417490, failed00417490, total00417490);

    std::size_t passed004173d0 = 0;
    std::size_t failed004173d0 = 0;
    const std::size_t total004173d0 =
        sizeof(kTests004173d0) / sizeof(kTests004173d0[0]);

    std::printf("FUN_004173d0 tests:\n");
    for (const TwoDwordUpdateTestCase& test : kTests004173d0) {
        std::uint32_t storage[4] = {
            0xA5A5A5A5u, test.initial_first, test.initial_second,
            0x5A5A5A5Au};
        std::uint32_t unrelated_sentinel = 0x13579BDFu;
        FUN_004173d0(&storage[1], test.param_2, test.param_3);
        const bool first_ok = storage[1] == test.expected_first;
        const bool second_ok = storage[2] == test.expected_second;
        const bool pre_guard_unchanged = storage[0] == 0xA5A5A5A5u;
        const bool post_guard_unchanged = storage[3] == 0x5A5A5A5Au;
        const bool unrelated_unchanged =
            unrelated_sentinel == 0x13579BDFu;
        const bool ok = first_ok && second_ok && pre_guard_unchanged &&
                        post_guard_unchanged && unrelated_unchanged;
        if (ok) {
            ++passed004173d0;
        } else {
            ++failed004173d0;
        }
        std::printf(
            "%s %s d0=0x%08llX d1=0x%08llX p2=0x%08llX p3_bits=0x%08llX "
            "expected=(0x%08llX,0x%08llX) actual=(0x%08llX,0x%08llX) "
            "pre_guard=%s post_guard=%s unrelated_sentinel=%s\n",
            ok ? "PASS" : "FAIL", test.id,
            static_cast<unsigned long long>(test.initial_first),
            static_cast<unsigned long long>(test.initial_second),
            static_cast<unsigned long long>(test.param_2),
            static_cast<unsigned long long>(
                static_cast<std::uint32_t>(test.param_3)),
            static_cast<unsigned long long>(test.expected_first),
            static_cast<unsigned long long>(test.expected_second),
            static_cast<unsigned long long>(storage[1]),
            static_cast<unsigned long long>(storage[2]),
            pre_guard_unchanged ? "unchanged" : "modified",
            post_guard_unchanged ? "unchanged" : "modified",
            unrelated_unchanged ? "unchanged" : "modified");
    }

    std::printf("FUN_004173d0 summary: %zu passed, %zu failed, %zu total\n",
                passed004173d0, failed004173d0, total004173d0);
    std::printf("Overall summary: %zu passed, %zu failed, %zu total\n",
                passed + passed00417660 + passed004174f0 + passed0041a060 +
                    passed0041c040 + passed004174e0 + passed0041a610 +
                    passed00424370 + passed00420a20 + passed00417490 +
                    passed004173d0,
                failed + failed00417660 + failed004174f0 + failed0041a060 +
                    failed0041c040 + failed004174e0 + failed0041a610 +
                    failed00424370 + failed00420a20 + failed00417490 +
                    failed004173d0,
                total + total00417660 + total004174f0 + total0041a060 +
                    total0041c040 + total004174e0 + total0041a610 +
                    total00424370 + total00420a20 + total00417490 +
                    total004173d0);
    return (failed == 0 && failed00417660 == 0 && failed004174f0 == 0 &&
            failed0041a060 == 0 && failed0041c040 == 0 &&
            failed004174e0 == 0 && failed0041a610 == 0 &&
            failed00424370 == 0 && failed00420a20 == 0 &&
            failed00417490 == 0 && failed004173d0 == 0)
               ? 0
               : 1;
}
