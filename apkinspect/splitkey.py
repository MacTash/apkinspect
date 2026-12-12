#!/usr/bin/env python3
"""Find split-array XOR key candidates in static dexdump disassembly."""
import json
import re
from typing import Dict, Iterator, List, Optional, Tuple

from .common import ToolError, read_file, write_file

CLASS = re.compile(r"Class descriptor\s*:\s*'([^']+)'")
METHOD = re.compile(r"^\s*name\s*:\s*'([^']+)'", re.MULTILINE)
CONST = re.compile(r'\bconst(?:/16|/4|/high16)? v(\d+), #int (-?\d+)')
PUT = re.compile(r'\baput-byte v(\d+), v(\d+), v(\d+)')
MOVE = re.compile(r'\bmove(?:/from16|/16)? v(\d+), v(\d+)')


def decode_dump(raw: bytes) -> str:
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        encoding = 'utf-16'
    elif raw and raw.count(b'\x00') > len(raw) // 4:
        encoding = 'utf-16le' if raw[1::2].count(0) > raw[::2].count(0) else 'utf-16be'
    else:
        encoding = 'utf-8-sig'
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError:
        raise ToolError('dexdump file is not valid UTF-8 or UTF-16')


def methods(text: str) -> Iterator[Tuple[str, str, str]]:
    classes = list(CLASS.finditer(text))
    for index, cls in enumerate(classes):
        end = classes[index + 1].start() if index + 1 < len(classes) else len(text)
        segment = text[cls.end():end]
        names = list(METHOD.finditer(segment))
        for position, name in enumerate(names):
            stop = names[position + 1].start() if position + 1 < len(names) else len(segment)
            body = segment[name.end():stop].split('catches', 1)[0]
            yield cls.group(1), name.group(1), body


def extract_key(body: str, size: Optional[int] = None) -> bytes:
    registers: Dict[int, int] = {}
    arrays: Dict[int, Dict[int, int]] = {}
    for line in body.splitlines():
        match = CONST.search(line)
        if match:
            # Preserve full indices; only aput-byte truncates stored values.
            registers[int(match.group(1))] = int(match.group(2))
            continue
        match = MOVE.search(line)
        if match:
            target, source = map(int, match.groups())
            if source in registers:
                registers[target] = registers[source]
            else:
                registers.pop(target, None)
            continue
        match = PUT.search(line)
        if match:
            value_reg, array_reg, index_reg = map(int, match.groups())
            if value_reg not in registers or index_reg not in registers:
                raise ToolError('splitkey could not resolve a register value')
            index = registers[index_reg]
            if not 0 <= index < (size if size is not None else 32):
                raise ToolError('splitkey index out of range: %d' % index)
            arrays.setdefault(array_reg, {})[index] = registers[value_reg] & 0xFF
            continue
        # Stop at control flow: initialized halves can be XORed without
        # interpreting the subsequent loop, but incomplete halves must fail.
        if re.search(r'\b(?:if-\S+|goto(?:/\d+)?|packed-switch|sparse-switch)\s', line):
            break
        written = re.search(r'\b(?:move-result\S*|aget\S*|sget\S*|iget\S*|new-\S+|'
                            r'array-length|const-\S+|(?:add|sub|mul|div|rem|and|or|xor|shl|shr|ushr)-\S+)'
                            r'\s+v(\d+)', line)
        if written:
            register = int(written.group(1))
            registers.pop(register, None)
            if 'new-array' in line:
                arrays.pop(register, None)
    if len(arrays) != 2:
        raise ToolError('splitkey requires exactly two initialized byte arrays')
    first, second = arrays.values()
    length = len(first) if size is None else size
    if size is None and length not in (16, 24, 32):
        raise ToolError('splitkey did not find an AES-sized candidate')
    expected = set(range(length))
    if set(first) != expected or set(second) != expected:
        raise ToolError('splitkey did not find a complete key')
    return bytes(first[index] ^ second[index] for index in range(length))


def find_keys(text: str, cls: Optional[str] = None, method: Optional[str] = None,
              size: Optional[int] = None) -> List[dict]:
    if size is not None and not 1 <= size <= 4096:
        raise ToolError('size must be between 1 and 4096')
    candidates = []
    last_error = None
    matched = False
    for descriptor, name, body in methods(text):
        if cls is not None and cls not in descriptor:
            continue
        if method is not None and method != name:
            continue
        matched = True
        try:
            key = extract_key(body, size)
        except ToolError as error:
            last_error = error
            continue
        candidates.append({'class': descriptor, 'method': name, 'hex': key.hex(),
                           'length': len(key), 'status': 'candidate'})
    if not candidates:
        if matched and cls is not None and method is not None and last_error is not None:
            raise last_error
        raise ToolError('no complete split-array keys found matching the class/method filters')
    return candidates


def register(sub):
    parser = sub.add_parser('splitkey', help='find split-array key candidates in dexdump output')
    parser.add_argument('dump', help='dexdump -d output file (UTF-8 or UTF-16)')
    parser.add_argument('--class', dest='cls', help='optional class descriptor substring')
    parser.add_argument('--method', help='optional key-builder method name')
    parser.add_argument('--size', type=int, help='key length (default: detect 16, 24 or 32 bytes)')
    parser.add_argument('--json', action='store_true', dest='as_json')
    parser.add_argument('-o', '--output', help='write the single matching key')
    parser.add_argument('--format', choices=('raw', 'hex'), default='raw',
                        help='output file format (default: raw; hex works with --key-file)')
    parser.set_defaults(func=run)


def run(args) -> int:
    candidates = find_keys(decode_dump(read_file(args.dump, 'dexdump file')),
                           args.cls, args.method, args.size)
    if args.output:
        if len(candidates) != 1:
            raise ToolError('multiple key candidates; narrow --class/--method before writing a key')
        value = candidates[0]['hex']
        write_file(args.output, (value + '\n').encode('ascii')
                   if args.format == 'hex' else bytes.fromhex(value))
    if args.as_json:
        print(json.dumps(candidates, indent=2, sort_keys=True))
    else:
        for item in candidates:
            print('%s -> %s: key candidate %s' % (item['class'], item['method'], item['hex']))
        if args.output:
            print('written to %s' % args.output)
    return 0
