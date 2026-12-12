"""Bounded static key candidates from APK strings; candidates are not proof."""
import argparse
import base64
import binascii
import hashlib
import json
import re
import zipfile
import zlib
from dataclasses import dataclass
from typing import List

from .common import ToolError, read_key, verify_zip

MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_SCAN_MEMBERS = 128
MAX_STRINGS = 4096
DEFAULT_MAX_KEYS = 256
TOKEN = re.compile(rb'(?<![A-Za-z0-9_+/=.-])[A-Za-z0-9_+/=.-]{8,256}(?![A-Za-z0-9_+/=.-])')
WIDE = re.compile(rb'(?:[\x20-\x7e]\x00){8,256}')
ASSIGNMENT = re.compile(
    rb'''(?i)(?<![\w])(?:["']?(?:key|secret|password|aes_key|xor_key|encryption_key)["']?)'''
    rb'''\s*[:=]\s*["']?([A-Za-z0-9_+/=.-]{8,256})(?![A-Za-z0-9_+/=.-])''')


@dataclass(frozen=True)
class KeyCandidate:
    value: bytes
    source: str
    offset: int
    encoding: str

    def report(self, show_values: bool = False) -> dict:
        item = {'source': self.source, 'offset': self.offset,
                'encoding': self.encoding, 'length': len(self.value),
                'sha256': hashlib.sha256(self.value).hexdigest(),
                'status': 'candidate'}
        if show_values:
            item['hex'] = self.value.hex()
        return item


def key_limit(value: str) -> int:
    try:
        count = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError('key limit must be an integer')
    if not 1 <= count <= 4096:
        raise argparse.ArgumentTypeError('key limit must be between 1 and 4096')
    return count


def _tokens(data: bytes):
    # Prefer explicitly named configuration values to unrelated identifiers.
    for match in ASSIGNMENT.finditer(data):
        yield match.group(1), match.start(1)
    for match in TOKEN.finditer(data):
        yield match.group(), match.start()


def _strings(data: bytes):
    # Offsets always refer to the original archive member, including UTF-16LE.
    for index, (token, offset) in enumerate(_tokens(data)):
        if index >= MAX_STRINGS:
            break
        yield token, offset, 'text'
    for index, match in enumerate(WIDE.finditer(data)):
        if index >= MAX_STRINGS:
            break
        for token, offset in _tokens(match.group()[::2]):
            yield token, match.start() + offset * 2, 'utf-16le'


def _variants(token: bytes, encoding: str):
    raw_hex = token[2:] if token.lower().startswith(b'0x') else token
    if len(raw_hex) % 2 == 0 and re.fullmatch(rb'[0-9a-fA-F]{16,256}', raw_hex):
        yield bytes.fromhex(raw_hex.decode('ascii')), encoding + '/hex'
    if len(token) % 4 == 0 and re.fullmatch(rb'[A-Za-z0-9+/]+={0,2}', token):
        try:
            decoded = base64.b64decode(token, validate=True)
            if 8 <= len(decoded) <= 128:
                yield decoded, encoding + '/base64'
        except (ValueError, binascii.Error):
            pass
    if 8 <= len(token) <= 128:
        yield token, encoding


def scan_keys(apk: str, max_keys: int = DEFAULT_MAX_KEYS) -> List[KeyCandidate]:
    if not 1 <= max_keys <= 4096:
        raise ToolError('key limit must be between 1 and 4096')
    candidates = []
    seen = set()
    remaining = MAX_SCAN_BYTES
    try:
        with zipfile.ZipFile(apk) as archive:
            sources = []
            for info in archive.infolist():
                name = info.filename
                if info.is_dir() or info.flag_bits & 1 or info.file_size > MAX_MEMBER_BYTES:
                    continue
                if name.startswith('lib/') and name.endswith('.so'):
                    priority = 0
                elif re.fullmatch(r'classes(?:\d+)?\.dex', name):
                    priority = 1
                elif name == 'resources.arsc' or name.endswith(('.json', '.xml', '.txt', '.properties')):
                    priority = 2
                else:
                    continue
                sources.append((priority, name, info))
            sources.sort(key=lambda item: (item[0], item[1]))
            for _, name, info in sources[:MAX_SCAN_MEMBERS]:
                if info.file_size > remaining:
                    continue
                remaining -= info.file_size
                try:
                    with archive.open(info) as stream:
                        data = stream.read(min(MAX_MEMBER_BYTES, info.file_size) + 1)
                    if len(data) > info.file_size:
                        continue
                except (OSError, RuntimeError, EOFError, zipfile.BadZipFile,
                        zlib.error, NotImplementedError):
                    continue
                for token, offset, encoding in _strings(data):
                    for value, kind in _variants(token, encoding):
                        if value in seen:
                            continue
                        seen.add(value)
                        candidates.append(KeyCandidate(value, name, offset, kind))
                        if len(candidates) >= max_keys:
                            return candidates
    except (OSError, RuntimeError, EOFError, zipfile.BadZipFile) as error:
        raise ToolError('could not scan APK keys: %s' % error)
    return candidates


def xor_bytes(data: bytes, key: bytes, offset: int = 0) -> bytes:
    if not key:
        raise ToolError('key must not be empty')
    return bytes(value ^ key[(index + offset) % len(key)]
                 for index, value in enumerate(data))


def add_xor_options(parser) -> None:
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--key', help='key text (default: known family key)')
    source.add_argument('--key-hex', help='key as hex, including non-text keys')
    source.add_argument('--key-file', help='file containing key hex')
    source.add_argument('--auto-key', action='store_true',
                        help='try the family key and APK string candidates; verify the ZIP')
    parser.add_argument('--max-keys', type=key_limit, default=DEFAULT_MAX_KEYS)


def decrypt_xor(args, data: bytes, default: bytes, offset: int = 0) -> bytes:
    if getattr(args, 'auto_key', False):
        if args.no_verify:
            raise ToolError('--auto-key requires verification; remove --no-verify')
        candidates = [default] + [item.value for item in scan_keys(args.apk, args.max_keys)]
        for key in dict.fromkeys(candidates):
            if xor_bytes(data[:4], key, offset) not in (b'PK\x03\x04', b'PK\x05\x06'):
                continue
            plaintext = xor_bytes(data, key, offset)
            try:
                verify_zip(plaintext)
            except ToolError:
                continue
            return plaintext
        raise ToolError('no candidate key produced a valid ZIP within the scan limits')
    if getattr(args, 'key_hex', None) is not None or getattr(args, 'key_file', None) is not None:
        key = read_key(args.key_hex, args.key_file)
    else:
        key = args.key.encode() if args.key is not None else default
    return xor_bytes(data, key, offset)


def register(sub):
    parser = sub.add_parser('keys', help='find static key candidates in APK strings')
    parser.add_argument('apk', help='APK or carrier ZIP')
    parser.add_argument('--max-keys', type=key_limit, default=DEFAULT_MAX_KEYS)
    parser.add_argument('--json', action='store_true', dest='as_json')
    parser.add_argument('--show-values', action='store_true', help='include candidate key hex')
    parser.set_defaults(func=run)


def run(args) -> int:
    candidates = scan_keys(args.apk, args.max_keys)
    reports = [candidate.report(args.show_values) for candidate in candidates]
    if args.as_json:
        print(json.dumps(reports, indent=2, sort_keys=True))
    else:
        print('%d unverified key candidates (bounded string scan)' % len(candidates))
        for item in reports:
            print('%s+0x%x %s %d bytes sha256=%s%s' % (
                item['source'], item['offset'], item['encoding'], item['length'],
                item['sha256'], ' hex=' + item['hex'] if args.show_values else ''))
    return 0
