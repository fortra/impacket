# Impacket - Collection of Python classes for working with network protocols.
#
# Copyright Fortra, LLC and its affiliated companies
#
# All rights reserved.
#
# This software is provided under a slightly modified version
# of the Apache Software License. See the accompanying LICENSE file
# for more information.
#
# Description:
#   Offline tests for decoding registry values returned by [MS-RRP]
#
import unittest

from impacket.dcerpc.v5 import rrp


class FakeDCE:
    """Answers every BaseRegQueryValue request with the same value."""

    def __init__(self, value_type, data):
        self.response = {'lpType': value_type, 'lpData': [data[i:i + 1] for i in range(len(data))]}

    def request(self, request):
        return self.response


def query_value(value_type, data):
    return rrp.hBaseRegQueryValue(FakeDCE(value_type, data), rrp.RPC_HKEY(), 'value')


class RegistryStringValueTests(unittest.TestCase):

    STRING_TYPES = (rrp.REG_SZ, rrp.REG_EXPAND_SZ)
    # A lone high surrogate, which is not valid UTF-16
    INVALID_UTF16 = b'9\x00h\xd8'

    def check(self, value_type, data, expected):
        with self.subTest(value_type=value_type, data=data):
            self.assertEqual(query_value(value_type, data), (value_type, expected))

    def test_data_after_the_terminator_is_ignored(self):
        text = 'Mountain Standard Time\x00'
        for value_type in self.STRING_TYPES:
            for trailing in (self.INVALID_UTF16, b'\x41', 'junk'.encode('utf-16le')):
                self.check(value_type, text.encode('utf-16le') + trailing, text)

    def test_terminator_is_matched_on_a_character_boundary(self):
        # U+0041 U+0100 is encoded as 41 00 00 01: the
        # adjacent zero bytes belong to two different characters.
        text = 'A\u0100B\x00'
        for value_type in self.STRING_TYPES:
            self.check(value_type, text.encode('utf-16le') + self.INVALID_UTF16, text)

    def test_strings_without_trailing_data_are_unchanged(self):
        for value_type in self.STRING_TYPES:
            for text in ('', '\x00', 'value', 'value\x00', 'caf\u00e9 \U0001f600\x00'):
                self.check(value_type, text.encode('utf-16le'), text)

    def test_invalid_data_before_the_terminator_is_still_an_error(self):
        for value_type in self.STRING_TYPES:
            with self.subTest(value_type=value_type):
                with self.assertRaises(UnicodeDecodeError):
                    query_value(value_type, self.INVALID_UTF16 + b'\x00\x00')

    def test_multi_sz_keeps_every_string(self):
        # PendingFileRenameOperations uses empty strings for files to delete.
        text = '\\??\\C:\\one\x00\x00\\??\\C:\\two\x00\x00\x00'
        self.check(rrp.REG_MULTI_SZ, text.encode('utf-16le'), text)


if __name__ == '__main__':
    unittest.main(verbosity=1)
