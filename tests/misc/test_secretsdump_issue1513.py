# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies
#
# All rights reserved.
#
# This SOFTWARE is provided under the terms of the Revised BSD License listed
# in the file LICENSE in the root directory of this package.
#
# Description:
#   Offline regression tests for fortra/impacket#1513
#   ("secretsdump.py - unpack requires a buffer of 8 bytes").
#
#   When ATTk590689 (pekList) is stored by ESE as an out-of-line long value
#   (TAGGED_DATA_TYPE_STORED), the in-record bytes are only the 4-byte
#   long-value key. Impacket's ESE reader returns those 4 bytes, and
#   PEKLIST_ENC then fails unpacking its 8-byte Header. These tests pin the
#   minimal guard: validate pekList candidates, skip invalid/short ones,
#   and raise an actionable error if no valid candidate exists.
#

import binascii
import unittest

from impacket.examples.secretsdump import CryptoCommon, NTDSHashes, _isValidPekListBlob


def _peklist_blob(version=3, key_count=4):
    # 8-byte header + 16-byte key material + 16-byte-aligned ciphertext
    header = bytes([version]) + b'\x00' * 7
    key_material = b'\x11' * 16
    ciphertext = b'\x00' * (32 + 20 * key_count)   # 112 bytes for key_count=4
    return header + key_material + ciphertext


class TestPekListValidation(unittest.TestCase):
    def test_four_byte_long_value_key_is_rejected(self):
        # Exact buffer from issue #1513 (record data was b'7e554e00' -> hex)
        self.assertFalse(_isValidPekListBlob(binascii.unhexlify(b'7e554e00')))
        self.assertFalse(_isValidPekListBlob(b'~UN\x00'))

    def test_truncated_header_is_rejected(self):
        self.assertFalse(_isValidPekListBlob(b'\x02\x00\x00\x00' + b'\x00' * 20))
        self.assertFalse(_isValidPekListBlob(b'\x02\x00\x00\x00'))
        self.assertFalse(_isValidPekListBlob(b''))
        self.assertFalse(_isValidPekListBlob(None))

    def test_wrong_version_is_rejected(self):
        blob = bytearray(_peklist_blob(version=2))
        blob[0] = 0x04
        self.assertFalse(_isValidPekListBlob(bytes(blob)))

    def test_version_2_and_3_are_accepted(self):
        self.assertTrue(_isValidPekListBlob(_peklist_blob(version=2)))
        self.assertTrue(_isValidPekListBlob(_peklist_blob(version=3)))

    def test_version_3_requires_block_aligned_ciphertext(self):
        self.assertFalse(_isValidPekListBlob(_peklist_blob(version=3) + b'\x00'))

    def test_version_2_does_not_require_block_aligned_ciphertext(self):
        # v2 is RC4, not AES-CBC, so a non-multiple-of-16 length is fine
        # as long as it meets the minimum length.
        self.assertTrue(_isValidPekListBlob(_peklist_blob(version=2) + b'\x00'))


class _FakeESEDB:
    def __init__(self, rows):
        self._rows = rows
        self._index = 0

    def getNextRow(self, cursor, filter_tables=None):
        row = self._rows[self._index] if self._index < len(self._rows) else None
        self._index += 1
        return row


class TestGetPekSkipsLongValueRow(unittest.TestCase):
    def _hashes(self, rows):
        hashes = NTDSHashes.__new__(NTDSHashes)          # bypass __init__ (no files)
        hashes._NTDSHashes__ESEDB = _FakeESEDB(rows)
        hashes._NTDSHashes__cursor = None
        hashes._NTDSHashes__filter_tables_usersecret = {NTDSHashes.NAME_TO_INTERNAL['pekList']}
        hashes._NTDSHashes__PEK = []
        hashes._NTDSHashes__tmpUsers = []
        hashes._NTDSHashes__bootKey = b'\x00' * 16
        hashes._NTDSHashes__cryptoCommon = CryptoCommon()
        return hashes

    def test_bogus_candidate_is_skipped_and_valid_one_used(self):
        key = NTDSHashes.NAME_TO_INTERNAL['pekList']
        rows = [
            {key: b'7e554e00'},                          # STORED long-value key
            {key: binascii.hexlify(_peklist_blob(version=2))},
        ]
        hashes = self._hashes(rows)
        hashes._NTDSHashes__getPek()
        self.assertEqual(len(hashes._NTDSHashes__PEK), 4)  # 32-byte hdr + 4*20-byte entries

    def test_only_bogus_candidate_raises_actionable_error(self):
        key = NTDSHashes.NAME_TO_INTERNAL['pekList']
        hashes = self._hashes([{key: b'7e554e00'}])
        with self.assertRaisesRegex(Exception, r'long[- ]value'):
            hashes._NTDSHashes__getPek()


if __name__ == '__main__':
    unittest.main()
