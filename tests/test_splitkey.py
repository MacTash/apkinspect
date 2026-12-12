import contextlib
import io
import json
import os
import tempfile
import unittest

from apkinspect import splitkey
from apkinspect.__main__ import main
from apkinspect.common import ToolError


def make_method(size=32, registers=(1, 2), name='keyBuilder'):
    lines = ["  name : '%s'" % name]
    for array, register in enumerate(registers):
        for index in range(size):
            lines.extend(['const/16 v3, #int %d' % index,
                          'const/16 v4, #int %d' % (-index - array - 1),
                          'aput-byte v4, v%d, v3' % register])
    lines.append('catches : 0')
    return '\n'.join(lines)


def make_dump(size=32, registers=(1, 2)):
    return "Class descriptor :\n  'Lexample/Loader;'\n" + make_method(size, registers)


class SplitKeyTests(unittest.TestCase):
    def test_auto_detects_class_method_size_and_registers(self):
        for size in (16, 24, 32):
            with self.subTest(size=size):
                found = splitkey.find_keys(make_dump(size, (7, 9)))
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0]['class'], 'Lexample/Loader;')
                self.assertEqual(found[0]['method'], 'keyBuilder')
                self.assertEqual(bytes.fromhex(found[0]['hex']),
                                 bytes(((-i - 1) & 255) ^ ((-i - 2) & 255) for i in range(size)))

    def test_utf8_and_utf16_both_byte_orders(self):
        dump = make_dump()
        for encoding in ('utf-8', 'utf-8-sig', 'utf-16', 'utf-16le', 'utf-16be'):
            with self.subTest(encoding=encoding):
                self.assertEqual(splitkey.decode_dump(dump.encode(encoding)), dump)
        self.assertEqual(splitkey.decode_dump(b'\xfe\xff' + dump.encode('utf-16be')), dump)

    def test_invalid_encoding_is_not_silently_dropped(self):
        with self.assertRaises(ToolError):
            splitkey.decode_dump(b'bad\xfftext')

    def test_short_class_boundary_does_not_leak_methods(self):
        dump = "Class descriptor : 'Lfirst;'\n" + make_dump()
        with self.assertRaises(ToolError):
            splitkey.find_keys(dump, cls='first', method='keyBuilder')

    def test_method_boundary_does_not_combine_partial_arrays(self):
        body = make_method()
        start = body.index('aput-byte v4, v2, v3')
        dump = "Class descriptor : 'Lexample;'\n" + body[:start] + "\nname : 'other'\n" + body[start:]
        with self.assertRaises(ToolError):
            splitkey.find_keys(dump)

    def test_indices_are_not_truncated_to_bytes(self):
        for index in (-1, 256):
            with self.subTest(index=index):
                body = make_method().replace('const/16 v3, #int 0\n', 'const/16 v3, #int %d\n' % index, 1)
                with self.assertRaisesRegex(ToolError, 'out of range'):
                    splitkey.extract_key(body, 32)

    def test_move_register_is_resolved(self):
        body = make_method().replace('aput-byte v4,', 'move v5, v4\naput-byte v5,')
        self.assertEqual(splitkey.extract_key(body), splitkey.extract_key(make_method()))

    def test_overwritten_constant_does_not_produce_key(self):
        body = make_method().replace('aput-byte v4,', 'move-result v4\naput-byte v4,', 1)
        with self.assertRaisesRegex(ToolError, 'resolve'):
            splitkey.extract_key(body)

    def test_control_flow_before_initialization_is_rejected(self):
        with self.assertRaises(ToolError):
            splitkey.extract_key('goto 0123\n' + make_method())

    def test_ambiguous_output_is_rejected_and_filters_select_one(self):
        with tempfile.TemporaryDirectory() as directory:
            source, output = os.path.join(directory, 'dump.txt'), os.path.join(directory, 'key.hex')
            with open(source, 'w') as stream:
                stream.write(make_dump() + '\n' + make_method(name='other'))
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(['splitkey', source, '-o', output]), 1)
            self.assertFalse(os.path.exists(output))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                result = main(['splitkey', source, '--method', 'other', '--format', 'hex',
                               '-o', output, '--json'])
            self.assertEqual(result, 0)
            report = json.loads(stdout.getvalue())
            self.assertEqual(report[0]['method'], 'other')
            with open(output) as stream:
                self.assertEqual(stream.read().strip(), report[0]['hex'])


if __name__ == '__main__':
    unittest.main()
