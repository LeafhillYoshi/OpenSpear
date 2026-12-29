#!/usr/bin/env python3
"""Extract Ghidra-style FUN_<8 hex> and sub_<8 hex> function definitions.

This is a conservative lexical scanner for decompiler-generated C exports.
It does not attempt to understand C types or function semantics. A candidate is
accepted only when it appears at file scope, has a balanced parameter list,
and is followed by a brace-balanced function body. Comments and string/char
literals are ignored while scanning delimiters.

The input source is read-only. CSV output is created only when --output is
provided, and existing output files are never overwritten unless --force is
explicitly supplied.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

SYMBOL_RE = re.compile(r"(?:FUN|sub)_[0-9A-Fa-f]{8}\Z")
ADDRESS_RE = re.compile(r"(?:FUN|sub)_([0-9A-Fa-f]{8})\Z")
ATTRIBUTE_NAMES = {"__attribute__", "__declspec"}
POST_DECL_QUALIFIERS = {"__noreturn", "__inline", "inline", "noinline"}
CSV_FIELDS = [
    "Function Symbol",
    "Function Address",
    "Signature",
    "Start Line",
    "End Line",
    "Body Start Line",
    "Body End Line",
    "Parse Status",
]


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    start: int
    end: int
    line: int


@dataclass(frozen=True)
class FunctionRecord:
    symbol: str
    address: str
    signature: str
    start_line: int
    end_line: int
    body_start_line: int
    body_end_line: int
    parse_status: str = "brace-balanced"


@dataclass(frozen=True)
class Candidate:
    symbol: str
    line: int
    classification: str


class ScanError(Exception):
    pass


def tokenize_c(text: str) -> list[Token]:
    """Tokenize enough C syntax to safely balance (), {}, comments and literals."""
    tokens: list[Token] = []
    i = 0
    line = 1
    n = len(text)

    while i < n:
        ch = text[i]

        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue

        if text.startswith("//", i):
            newline = text.find("\n", i + 2)
            if newline == -1:
                break
            i = newline
            continue

        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                raise ScanError(f"Unterminated block comment beginning near line {line}")
            line += text.count("\n", i, end + 2)
            i = end + 2
            continue

        if ch in ('"', "'"):
            quote = ch
            start = i
            start_line = line
            i += 1
            while i < n:
                if text[i] == "\\":
                    # Escaped character or escaped newline.
                    if i + 1 < n and text[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            else:
                raise ScanError(f"Unterminated string/character literal beginning near line {start_line}")
            tokens.append(Token("literal", "<literal>", start, i, start_line))
            continue

        if ch.isalpha() or ch == "_":
            start = i
            start_line = line
            i += 1
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            tokens.append(Token("identifier", text[start:i], start, i, start_line))
            continue

        if ch.isdigit():
            start = i
            start_line = line
            i += 1
            while i < n and (text[i].isalnum() or text[i] in "._"):
                i += 1
            tokens.append(Token("number", text[start:i], start, i, start_line))
            continue

        tokens.append(Token("punct", ch, i, i + 1, line))
        i += 1

    return tokens


def matching_token(tokens: list[Token], open_index: int, opening: str, closing: str) -> int | None:
    """Return the matching closing delimiter index, ignoring literal contents."""
    if open_index >= len(tokens) or tokens[open_index].value != opening:
        return None
    depth = 0
    for index in range(open_index, len(tokens)):
        value = tokens[index].value
        if value == opening:
            depth += 1
        elif value == closing:
            depth -= 1
            if depth == 0:
                return index
    return None


def skip_post_declarator_attributes(tokens: list[Token], index: int) -> int:
    """Skip common compiler attributes and optional Ghidra @address annotation."""
    while index < len(tokens):
        value = tokens[index].value
        if value in ATTRIBUTE_NAMES and index + 1 < len(tokens) and tokens[index + 1].value == "(":
            close = matching_token(tokens, index + 1, "(", ")")
            if close is None:
                return index
            index = close + 1
            continue
        if value in POST_DECL_QUALIFIERS:
            index += 1
            continue
        if value == "@" and index + 1 < len(tokens):
            next_value = tokens[index + 1].value
            if re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]{8}", next_value):
                index += 2
                continue
        break
    return index


def find_function_body(tokens: list[Token], symbol_index: int) -> tuple[int, int, str] | None:
    """Find parameter close and body brace for a symbol token, if it is a definition."""
    open_paren = symbol_index + 1
    if open_paren >= len(tokens) or tokens[open_paren].value != "(":
        return None

    close_paren = matching_token(tokens, open_paren, "(", ")")
    if close_paren is None:
        return None

    after = skip_post_declarator_attributes(tokens, close_paren + 1)
    if after >= len(tokens):
        return None

    if tokens[after].value == "{":
        return open_paren, after, "definition"
    if tokens[after].value == ";":
        return open_paren, after, "prototype"
    return open_paren, after, "other-declaration-or-ambiguous"


def scan_functions(text: str) -> tuple[list[FunctionRecord], list[Candidate], list[str]]:
    tokens = tokenize_c(text)
    functions: list[FunctionRecord] = []
    candidates: list[Candidate] = []
    warnings: list[str] = []

    i = 0
    declaration_start = 0
    while i < len(tokens):
        token = tokens[i]

        if token.kind == "identifier" and SYMBOL_RE.fullmatch(token.value):
            found = find_function_body(tokens, i)
            if found is not None:
                _open_paren, after, classification = found
                if classification == "prototype":
                    candidates.append(Candidate(token.value, token.line, "prototype"))
                elif classification == "other-declaration-or-ambiguous":
                    candidates.append(Candidate(token.value, token.line, classification))
                elif classification == "definition":
                    body_close = matching_token(tokens, after, "{", "}")
                    if body_close is None:
                        warnings.append(
                            f"Unbalanced function body for {token.value} beginning near line {token.line}"
                        )
                        i += 1
                        continue

                    # The declaration begins after the previous top-level ';' or
                    # completed top-level brace block. Use the symbol line as a
                    # conservative fallback if token context is unusual.
                    start_index = declaration_start
                    if start_index >= i:
                        start_index = i
                    start_token = tokens[start_index]
                    start_offset = start_token.start
                    body_open = tokens[after]
                    body_end = tokens[body_close]
                    raw_signature = text[start_offset:body_open.start].strip()
                    if not raw_signature:
                        raw_signature = text[token.start:body_open.start].strip()
                        start_token = token

                    address_match = ADDRESS_RE.fullmatch(token.value)
                    assert address_match is not None
                    address = "0x" + address_match.group(1).lower()

                    functions.append(
                        FunctionRecord(
                            symbol=token.value,
                            address=address,
                            signature=raw_signature,
                            start_line=start_token.line,
                            end_line=body_end.line,
                            body_start_line=body_open.line,
                            body_end_line=body_end.line,
                        )
                    )
                    i = body_close + 1
                    declaration_start = i
                    continue

        # At file scope, a non-function brace block (e.g. struct/union data
        # declarations) is skipped as a unit so function-like names inside it
        # are not mistaken for top-level definitions.
        if token.value == "{":
            close = matching_token(tokens, i, "{", "}")
            if close is None:
                warnings.append(f"Unbalanced top-level brace block beginning near line {token.line}")
                break
            i = close + 1
            declaration_start = i
            continue

        if token.value == ";":
            declaration_start = i + 1

        i += 1

    return functions, candidates, warnings


def human_summary(source: Path, raw: bytes, text: str, functions: list[FunctionRecord],
                  candidates: list[Candidate], warnings: list[str], expected: list[str],
                  list_all: bool) -> str:
    line_count = len(text.splitlines())
    sha = hashlib.sha256(raw).hexdigest()
    symbols = [record.symbol for record in functions]
    duplicates = sorted({symbol for symbol in symbols if symbols.count(symbol) > 1})
    found = set(symbols)

    out = [
        "Ghidra C export function extraction",
        f"Source: {source.resolve()}",
        f"Size: {len(raw):,} bytes",
        f"Lines: {line_count:,}",
        f"SHA-256: {sha}",
        f"Function definitions found: {len(functions)}",
        f"Prototype/ambiguous symbol candidates: {len(candidates)}",
        f"Warnings: {len(warnings)}",
    ]
    if expected:
        out.append("Expected-symbol checks:")
        for symbol in expected:
            out.append(f"  {'FOUND' if symbol in found else 'NOT FOUND'}: {symbol}")
    if duplicates:
        out.append("Duplicate function-definition symbols:")
        out.extend(f"  {symbol}" for symbol in duplicates)
    if functions:
        if list_all:
            out.append("All definitions:")
            out.extend(
                f"  {r.start_line}-{r.end_line}: {r.symbol} ({r.address})"
                for r in functions
            )
        else:
            out.append("First 10 definitions:")
            out.extend(
                f"  {r.start_line}-{r.end_line}: {r.symbol} ({r.address})"
                for r in functions[:10]
            )
            out.append("Last 10 definitions:")
            out.extend(
                f"  {r.start_line}-{r.end_line}: {r.symbol} ({r.address})"
                for r in functions[-10:]
            )
    if candidates:
        out.append("Non-definition candidates (not included in CSV):")
        out.extend(f"  line {c.line}: {c.symbol} [{c.classification}]" for c in candidates[:50])
        if len(candidates) > 50:
            out.append(f"  ... {len(candidates) - 50} additional candidates")
    if warnings:
        out.append("Warnings:")
        out.extend(f"  {warning}" for warning in warnings)
    return "\n".join(out)


def write_csv(output: Path, records: list[FunctionRecord], force: bool) -> None:
    output = output.expanduser()
    if not output.parent.exists():
        raise OSError(f"Output directory does not exist: {output.parent}")
    mode = "w" if force else "x"
    with output.open(mode, encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for record in records:
            writer.writerow(
                {
                    "Function Symbol": record.symbol,
                    "Function Address": record.address,
                    "Signature": record.signature,
                    "Start Line": record.start_line,
                    "End Line": record.end_line,
                    "Body Start Line": record.body_start_line,
                    "Body End Line": record.body_end_line,
                    "Parse Status": record.parse_status,
                }
            )


def self_test() -> None:
    sample = r'''typedef struct Example { int x; } Example;
uint __cdecl FUN_0042dec0(int *param_1)
{
    const char *s = "brace } and FUN_00000000()";
    if (param_1) { *param_1 += 1; }
    /* } FUN_11111111(void) */
    return 0;
}
uint FUN_0042e913(void)
{
    return 1;
}
int FUN_0042dec0(void);
void sub_00401000(
    int a,
    int b
)
{
    if (a) {
        b++;
    }
}
'''
    records, candidates, warnings = scan_functions(sample)
    names = [r.symbol for r in records]
    assert names == ["FUN_0042dec0", "FUN_0042e913", "sub_00401000"], names
    assert records[0].start_line == 2 and records[0].end_line == 8, records[0]
    assert records[1].start_line == 9 and records[1].end_line == 12, records[1]
    assert records[2].start_line == 14 and records[2].end_line == 22, records[2]
    assert any(c.symbol == "FUN_0042dec0" and c.classification == "prototype" for c in candidates)
    assert not warnings, warnings
    print("Self-test passed: definitions, prototypes, multiline signatures, nested braces, strings and comments.")


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract Ghidra FUN_XXXXXXXX/sub_XXXXXXXX function definitions from a C export."
    )
    parser.add_argument("source", nargs="?", help="Path to ROGUESPEAR.c")
    parser.add_argument("--output", type=Path, help="Optional CSV output path (never overwrites by default)")
    parser.add_argument("--force", action="store_true", help="Allow overwriting the specified CSV output")
    parser.add_argument("--expect", action="append", default=[], help="Expected symbol to check; may be repeated")
    parser.add_argument("--expected-sha256", help="Refuse to scan if the input SHA-256 differs")
    parser.add_argument("--list-all", action="store_true", help="Print every extracted function, not just first/last ten")
    parser.add_argument("--self-test", action="store_true", help="Run built-in parser tests and exit")
    return parser.parse_args(argv)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if not args.source:
        print("ERROR: provide a source file or use --self-test", file=sys.stderr)
        return 2

    source = Path(args.source).expanduser()
    if not source.is_file():
        print(f"ERROR: source file does not exist or is not a regular file: {source}", file=sys.stderr)
        return 2

    try:
        raw = source.read_bytes()
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        print(f"ERROR: source is not valid UTF-8; refusing lossy decoding: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: cannot read source: {exc}", file=sys.stderr)
        return 2

    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if args.expected_sha256 and actual_sha256.lower() != args.expected_sha256.lower():
        print(
            "ERROR: source SHA-256 does not match the expected value. "
            f"Expected {args.expected_sha256}, got {actual_sha256}",
            file=sys.stderr,
        )
        return 2

    try:
        functions, candidates, warnings = scan_functions(text)
    except ScanError as exc:
        print(f"ERROR: lexical scan failed: {exc}", file=sys.stderr)
        return 2

    print(human_summary(source, raw, text, functions, candidates, warnings, args.expect, args.list_all))

    if args.output:
        try:
            write_csv(args.output, functions, args.force)
        except FileExistsError:
            print(f"ERROR: output already exists; refusing to overwrite: {args.output}", file=sys.stderr)
            return 3
        except OSError as exc:
            print(f"ERROR: could not write CSV: {exc}", file=sys.stderr)
            return 3

        # Read-back validation checks CSV row count and core identity fields.
        try:
            with args.output.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            expected_rows = [(r.symbol, r.address, str(r.start_line), str(r.end_line)) for r in functions]
            actual_rows = [
                (r["Function Symbol"], r["Function Address"], r["Start Line"], r["End Line"])
                for r in rows
            ]
            if actual_rows != expected_rows:
                print("ERROR: CSV read-back validation failed", file=sys.stderr)
                return 4
        except (OSError, KeyError, csv.Error) as exc:
            print(f"ERROR: CSV read-back validation failed: {exc}", file=sys.stderr)
            return 4
        print(f"CSV created and read-back validated: {args.output.resolve()}")
        print(f"CSV data rows: {len(rows)}")

    missing_expected = [symbol for symbol in args.expect if symbol not in {r.symbol for r in functions}]
    if missing_expected or warnings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
