import base64
import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from apkinspect import blind, keys
from apkinspect.__main__ import main
from apkinspect.common import ToolError
from tests.test_blind import make_dex, make_manifest, write_zip


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.apk = os.path.join(self.directory.name, 'carrier.zip')
        self.output = os.path.join(self.directory.name, 'output')
        self.key = b'SampleSpecificKey2026'
        self.inner = os.path.join(self.directory.name, 'inner.apk')
        write_zip(self.inner, {'AndroidManifest.xml': make_manifest(), 'classes.dex': make_dex()})
        with open(self.inner, 'rb') as stream:
            self.payload = stream.read()

    def invoke(self, argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = main(argv)
        return result, stdout.getvalue(), stderr.getvalue()

    def test_key_encodings_and_offsets(self):
        encoded = [('text', self.key), ('text/hex', self.key.hex().encode()),
                   ('text/base64', base64.b64encode(self.key)),
                   ('utf-16le', self.key.decode().encode('utf-16le'))]
        for kind, data in encoded:
            with self.subTest(kind=kind):
                write_zip(self.apk, {'lib/arm64-v8a/libpayload.so': b'\0\0' + data + b'\0\0'})
                found = [item for item in keys.scan_keys(self.apk) if item.value == self.key]
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].offset, 2)
                self.assertEqual(found[0].encoding, kind)

    def test_keys_are_deduplicated_and_bounded(self):
        write_zip(self.apk, {'classes.dex': self.key + b'\0' + self.key,
                             'assets/config.json': self.key})
        found = keys.scan_keys(self.apk)
        self.assertEqual(len([item for item in found if item.value == self.key]), 1)
        self.assertEqual(len(keys.scan_keys(self.apk, 1)), 1)
        with self.assertRaises(ToolError):
            keys.scan_keys(self.apk, 0)

    def test_properties_assignment_keeps_key_value_and_offset(self):
        for encoding in ('ascii', 'utf-16le'):
            with self.subTest(encoding=encoding):
                content = ('xor_key=' + self.key.decode()).encode(encoding)
                write_zip(self.apk, {'assets/config.properties': content})
                candidate = next(item for item in keys.scan_keys(self.apk) if item.value == self.key)
                self.assertEqual(candidate.offset, 8 if encoding == 'ascii' else 16)

    def test_key_scan_skips_large_sources(self):
        write_zip(self.apk, {'classes.dex': b'x' * 100, 'assets/key.txt': self.key})
        with mock.patch.object(keys, 'MAX_MEMBER_BYTES', 50):
            self.assertIn(self.key, [item.value for item in keys.scan_keys(self.apk)])

    def test_key_scan_total_byte_budget(self):
        write_zip(self.apk, {'classes.dex': self.key, 'assets/config.txt': b'AnotherKey123'})
        with mock.patch.object(keys, 'MAX_SCAN_BYTES', len(self.key)):
            self.assertTrue(all(item.source == 'classes.dex' for item in keys.scan_keys(self.apk)))

    def test_keys_json_values_are_opt_in(self):
        write_zip(self.apk, {'classes.dex': self.key})
        result, output, _ = self.invoke(['keys', self.apk, '--json'])
        self.assertEqual(result, 0)
        self.assertTrue(json.loads(output))
        self.assertNotIn(self.key.hex(), output)
        result, output, _ = self.invoke(['keys', self.apk, '--json', '--show-values'])
        self.assertEqual(result, 0)
        self.assertIn(self.key.hex(), output)

    def test_identify_reports_evidence_not_verified_family(self):
        write_zip(self.apk, {'assets/update.enc': b'unknown'})
        result, output, _ = self.invoke(['identify', self.apk, '--json'])
        self.assertEqual(result, 0)
        report = json.loads(output)
        self.assertFalse(report['complete_apk'])
        self.assertEqual(report['profiles'][0]['profile'], 'upd')
        self.assertFalse(report['profiles'][0]['verified'])

    def test_identify_normal_apk_does_not_claim_packer(self):
        result, output, _ = self.invoke(['identify', self.inner, '--json'])
        self.assertEqual(result, 0)
        self.assertTrue(json.loads(output)['complete_apk'])
        self.assertEqual(json.loads(output)['profiles'], [])

    def test_auto_key_verifies_custom_xor_key(self):
        write_zip(self.apk, {'assets/update.enc': keys.xor_bytes(self.payload, self.key),
                             'lib/arm64-v8a/libpayload.so': self.key})
        result, _, stderr = self.invoke(['upd', self.apk, '-o', self.output, '--auto-key'])
        self.assertEqual(result, 0, stderr)
        with open(self.output, 'rb') as stream:
            self.assertEqual(stream.read(), self.payload)

    def test_auto_key_rejects_magic_without_valid_zip(self):
        write_zip(self.apk, {'assets/update.enc': keys.xor_bytes(b'PK\x03\x04fake', self.key),
                             'classes.dex': self.key})
        result, _, stderr = self.invoke(['upd', self.apk, '-o', self.output, '--auto-key'])
        self.assertEqual(result, 1)
        self.assertIn('no candidate key', stderr)
        self.assertFalse(os.path.exists(self.output))

    def test_hex_key_and_stream_offset(self):
        key = bytes(range(16))
        write_zip(self.apk, {'assets/data': keys.xor_bytes(self.payload, key, 261)})
        result, _, stderr = self.invoke(['shard', self.apk, 'assets/data', '-o', self.output,
                                        '--key-hex', key.hex(), '--offset', '261'])
        self.assertEqual(result, 0, stderr)
        with open(self.output, 'rb') as stream:
            self.assertEqual(stream.read(), self.payload)

    def test_empty_explicit_key_is_not_replaced_with_default(self):
        write_zip(self.apk, {'assets/update.enc': b'bad'})
        result, _, stderr = self.invoke(['upd', self.apk, '-o', self.output, '--key', ''])
        self.assertEqual(result, 1)
        self.assertIn('must not be empty', stderr)

    def test_blind_discovers_hex_encoded_binary_key(self):
        key = bytes(range(16))
        write_zip(self.apk, {'assets/update.enc': keys.xor_bytes(self.payload, key),
                             'assets/config.json': json.dumps({'key': key.hex()})})
        result, _, stderr = self.invoke(['blind', self.apk, '-o', self.output,
                                        '--profile', 'upd', '--max-attempts', '2'])
        self.assertEqual(result, 0, stderr)
        self.assertTrue(blind.is_final_apk(os.path.join(self.output, 'final.apk')))

    def test_blind_discovers_xor_gzip_payload(self):
        write_zip(self.apk, {'assets/data.bin': keys.xor_bytes(gzip.compress(self.payload), self.key),
                             'classes.dex': self.key})
        result, _, stderr = self.invoke(['blind', self.apk, '-o', self.output,
                                        '--profile', 'xor-gzip'])
        self.assertEqual(result, 0, stderr)

    def test_discovery_can_be_disabled_and_respects_profile(self):
        write_zip(self.apk, {'assets/update.enc': keys.xor_bytes(self.payload, self.key),
                             'classes.dex': self.key})
        for extra in (['--no-key-scan'], ['--profile', 'lcg']):
            with self.subTest(extra=extra):
                result, _, _ = self.invoke(['blind', self.apk, '-o', self.output] + extra)
                self.assertEqual(result, 1)
                self.assertFalse(os.path.exists(os.path.join(self.output, 'final.apk')))

    def test_nested_apk_checked_without_manifest_repair_profile(self):
        write_zip(self.apk, {'payload.apk': self.payload})
        result, _, stderr = self.invoke(['blind', self.apk, '-o', self.output,
                                        '--profile', 'upd'])
        self.assertEqual(result, 0, stderr)

    def test_attempt_budget_does_not_discard_nested_apk(self):
        write_zip(self.apk, {'payload.apk': self.payload, 'assets/update.enc': b'invalid'})
        result, _, stderr = self.invoke(['blind', self.apk, '-o', self.output,
                                        '--profile', 'upd', '--max-attempts', '1'])
        self.assertEqual(result, 0, stderr)

    def test_depth_zero_does_not_extract_nested_apks(self):
        write_zip(self.apk, {'payload.apk': self.payload})
        result, _, _ = self.invoke(['blind', self.apk, '-o', self.output, '--max-depth', '0'])
        self.assertEqual(result, 1)
        self.assertEqual(os.listdir(os.path.join(self.output, 'artifacts')), [])

    def test_non_object_staged_metadata_does_not_abort_discovery(self):
        write_zip(self.apk, {'assets/packed/meta.json': '[]', 'payload.apk': self.payload})
        result, _, stderr = self.invoke(['blind', self.apk, '-o', self.output])
        self.assertEqual(result, 0, stderr)

    def test_spk_attempts_more_than_largest_binary(self):
        write_zip(self.apk, {'assets/decoy.bin': b'0' * 100, 'assets/payload.bin': b'payload'})
        with mock.patch.object(blind, '_invoke', return_value=(1, 'invalid')) as invoke:
            self.invoke(['blind', self.apk, '-o', self.output, '--profile', 'spk'])
        assets = [call.args[1][call.args[1].index('--asset') + 1] for call in invoke.call_args_list]
        self.assertEqual(assets, ['assets/decoy.bin', 'assets/payload.bin'])

    def test_reused_output_does_not_accept_stale_attempt_files(self):
        stale = os.path.join(self.output, 'attempts', 'attempt-0001')
        os.makedirs(stale)
        with open(os.path.join(stale, 'old.apk'), 'wb') as stream:
            stream.write(self.payload)
        write_zip(self.apk, {'assets/update.enc': b'invalid'})
        with mock.patch.object(blind, '_invoke', return_value=(0, '')):
            result, _, _ = self.invoke(['blind', self.apk, '-o', self.output,
                                        '--profile', 'upd', '--max-attempts', '1'])
        self.assertEqual(result, 1)
        self.assertFalse(os.path.exists(os.path.join(self.output, 'final.apk')))


if __name__ == '__main__':
    unittest.main()
