#include <climits>

static_assert(CHAR_BIT == 8,
              "FUN_00420a20 requires 8-bit bytes.");

// The volatile byte view preserves the original function's observed memory
// access sequence: the conditional initial read, the in-place digit
// substitution before pointer advance, and the semicolon shift loop's source
// read, destination write, repeated source read, pointer advance, and
// zero test. This is an implementation technique, not a claim that the
// original parameter was declared volatile.
//
// The exported C signature declares void, and the original machine code has no
// explicit return-value setup; residual EAX contents are not part of the
// reconstructed interface. The original symbol is retained. This native
// C++17 build uses 64-bit pointers and the native x86-64 calling convention
// rather than the original PE32/i386 __cdecl stack layout, 32-bit pointer
// width, and fault behaviour.
//
// GHIDRA: 0x00420a20 | FUN_00420a20 | STATUS: WIP
extern "C" void FUN_00420a20(char *param_1)
{
    volatile unsigned char *pointer =
        reinterpret_cast<volatile unsigned char *>(param_1);
    unsigned char current = *pointer;

    if (current == 0u) {
        return;
    }

process_current:
    if (current < 0x30u) {
        goto non_digit;
    }
    if (current > 0x39u) {
        goto non_digit;
    }
    current = static_cast<unsigned char>(current - 0x30u);
    *pointer = current;

advance:
    ++pointer;
    current = *pointer;
    if (current != 0u) {
        goto process_current;
    }
    return;

non_digit:
    if (current != 0x3bu) {
        goto advance;
    }

    {
        volatile unsigned char *shift_pointer = pointer;
        unsigned char second_read = 0u;
        do {
            const unsigned char first_read = shift_pointer[1];
            *shift_pointer = first_read;
            second_read = shift_pointer[1];
            ++shift_pointer;
        } while (second_read != 0u);
    }

    current = *pointer;
    if (current != 0u) {
        goto process_current;
    }
}
