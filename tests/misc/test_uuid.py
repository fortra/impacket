import unittest

from impacket import uuid


class UUIDParsingTests(unittest.TestCase):
    def test_string_to_bin(self):
        self.assertEqual(uuid.string_to_bin('12345678-1234-1234-1234-123456789abc').hex(),
                         '78563412341234121234123456789abc')

    def test_string_to_bin_malformed_raises(self):
        # Malformed dashed UUIDs must raise a clear ValueError, not
        # AttributeError ('NoneType' has no attribute 'groups')
        for bad in ('12345678-1234-1234-1234-123456789ab',    # group too short
                    '12345678-1234-1234-1234-123456789abz',   # non-hex character
                    'XX12345678-1234-1234-1234-123456789abc', # leading junk
                    '12345678-1234-1234-1234-123456789abcZZ', # trailing junk
                    '12345678-1234-1234-1234-123456789abc-1', # trailing extra group
                    ''):
            with self.assertRaises(ValueError, msg=bad):
                uuid.string_to_bin(bad)

    def test_uuidtup_to_string_roundtrip(self):
        # uuidtup_to_string must accept the (uuid, 'major.minor') tuples
        # produced by bin_to_uuidtup
        binary = uuid.uuidtup_to_bin(('12345678-1234-1234-1234-123456789abc', '1.2'))
        tup = uuid.bin_to_uuidtup(binary)
        self.assertEqual(uuid.uuidtup_to_string(tup), '12345678-1234-1234-1234-123456789ABC v1.2')

    def test_uuidtup_to_string_int_version(self):
        # The historical (uuid, (major, minor)) shape keeps working
        self.assertEqual(uuid.uuidtup_to_string(('12345678-1234-1234-1234-123456789abc', (1, 2))),
                         '12345678-1234-1234-1234-123456789abc v1.2')


if __name__ == '__main__':
    unittest.main()


class BinToStringTests(unittest.TestCase):
    def test_bin_to_string(self):
        binary = uuid.string_to_bin('12345678-1234-1234-1234-123456789abc')
        self.assertEqual(uuid.bin_to_string(binary), '12345678-1234-1234-1234-123456789ABC')

    def test_bin_to_string_wrong_length(self):
        # A non-16-byte UUID must raise a clear ValueError instead of
        # struct.error ('unpack requires a buffer of 8 bytes')
        for bad in (b'', b'12345678', b'12345678901234567'):
            with self.assertRaises(ValueError, msg=bad):
                uuid.bin_to_string(bad)
