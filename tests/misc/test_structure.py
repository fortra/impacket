#!/usr/bin/env python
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
import six
import unittest
from binascii import hexlify

from impacket.structure import Structure


def hexl(b):
    hexstr = str(hexlify(b).decode('ascii'))
    return ' '.join([hexstr[i:i + 8] for i in range(0, len(hexstr), 8)])


class _StructureTest(object):
    # Subclass:
    # - must define theClass
    # - may override alignment
    alignment = 0

    def create(self, data=None):
        if data is not None:
            return self.theClass(data, alignment=self.alignment)
        else:
            return self.theClass(alignment=self.alignment)

    def test_structure(self):
        # print()
        # print("-"*70)
        # testName = self.__class__.__name__
        # print("starting test: %s....." % testName)
        # Create blank structure and fill its fields
        a = self.create()
        self.populate(a)
        # a.dump("packing.....")
        # Get its binary representation
        a_str = a.getData()
        self.check_data(a_str)
        # print("packed: %r" % a_str)
        # print("unpacking.....")
        b = self.create(a_str)
        # b.dump("unpacked.....")
        # print("repacking.....")
        b_str = b.getData()
        self.assertEqual(b_str, a_str,
                         "ERROR: original packed and repacked don't match")

    def check_data(self, a_str):
        if hasattr(self, 'hexData'):
            # Regression check
            self.assertEqual(hexl(a_str), self.hexData)
        else:
            # Show result, to aid adding regression check
            print(self.__class__.__name__, hexl(a_str))


class Test_simple(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        commonHdr = ()
        structure = (
            ('int1', '!L'),
            ('len1', '!L-z1'),
            ('arr1', 'B*<L'),
            ('z1', 'z'),
            ('u1', 'u'),
            ('', '"COCA'),
            ('len2', '!H-:1'),
            ('', '"COCA'),
            (':1', ':'),
            ('int3', '>L'),
            ('code1', '>L=len(arr1)*2+0x1000'),
        )

    def populate(self, a):
        a['default'] = 'hola'
        a['int1'] = 0x3131
        a['int3'] = 0x45444342
        a['z1'] = 'hola'
        a['u1'] = 'hola'.encode('utf_16_le')
        a[':1'] = ':1234:'
        a['arr1'] = (0x12341234, 0x88990077, 0x41414141)
        # a['len1'] = 0x42424242

    hexData = '00003131 00000005 03341234 12770099 88414141 41686f6c 61006800 6f006c00 61000000 434f4341 0006434f 43413a31 3233343a 45444342 00001006'


class Test_fixedLength(Test_simple):
    def test_structure(self):
        a = self.create()
        self.populate(a)
        # Set a bogus length...
        a['len1'] = 0x42424242
        a_str = a.getData()
        if hasattr(self, 'hexData'):
            # Regression check
            self.assertEqual(hexl(a_str), self.hexData)
        else:
            print(hexl(a_str))
        # ... so that unpacking will now fail
        with six.assertRaisesRegex(self, Exception, r'not NUL terminated'):
            self.create(a_str)

    hexData = '00003131 42424242 03341234 12770099 88414141 41686f6c 61006800 6f006c00 61000000 434f4341 0006434f 43413a31 3233343a 45444342 00001006'


class Test_simple_aligned4(Test_simple):
    alignment = 4
    hexData = '00003131 00000005 03341234 12770099 88414141 41000000 686f6c61 00000000 68006f00 6c006100 00000000 434f4341 00060000 434f4341 3a313233 343a0000 45444342 00001006'

class Test_unicode_with_embedded_null(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        structure = (
            ('utf16', 'u'),
        )

    def populate(self, a):
        # Use a character whose low byte is 0x00 (U+0400) following an ASCII char.
        # Older calcUnpackSize logic stopped at the odd-offset 0x00 0x00 pair between chars.
        a['utf16'] = 'A\u0400'.encode('utf_16_le')

    hexData = '41000004 0000'

class Test_nested(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        class _Inner(Structure):
            structure = (('data', 'z'),)

        structure = (
            ('nest1', ':', _Inner),
            ('nest2', ':', _Inner),
            ('int', '<L'),
        )

    def populate(self, a):
        a['nest1'] = Test_nested.theClass._Inner()
        a['nest2'] = Test_nested.theClass._Inner()
        a['nest1']['data'] = 'hola manola'
        a['nest2']['data'] = 'chau loco'
        a['int'] = 0x12345678

    hexData = '686f6c61 206d616e 6f6c6100 63686175 206c6f63 6f007856 3412'


class Test_Optional(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        structure = (
            ('pName', '<L&Name'),
            ('pList', '<L&List'),
            ('Name', 'w'),
            ('List', '<H*<L'),
        )

    def populate(self, a):
        a['Name'] = 'Optional test'
        a['List'] = (1, 2, 3, 4)

    def check_data(self, a_str):
        # Pointer values change between runs, so ignore them
        filtered = ''.join(['-' if h == '-' else a
                            for a, h in zip(hexl(a_str), self.hexData)])
        self.assertEqual(filtered, self.hexData)

    hexData = '-------- -------- 07000000 07000000 00000000 4f707469 6f6e616c 20746573 74000400 01000000 02000000 03000000 04000000'


class Test_Optional_sparse(Test_Optional):
    def populate(self, a):
        Test_Optional.populate(self, a)
        del a['Name']

    hexData = '00000000 -------- 04000100 00000200 00000300 00000400 0000'


class Test_AsciiZArray(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        structure = (
            ('head', '<L'),
            ('array', 'B*z'),
            ('tail', '<L'),
        )

    def populate(self, a):
        a['head'] = 0x1234
        a['tail'] = 0xabcd
        a['array'] = ('hola', 'manola', 'te traje')

    hexData = '34120000 03686f6c 61006d61 6e6f6c61 00746520 7472616a 6500cdab 0000'


class Test_UnpackCode(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        structure = (
            ('leni', '<L=len(uno)*2'),
            ('cuchi', '_-uno', 'leni//2'),
            ('uno', ':'),
            ('dos', ':'),
        )

    def populate(self, a):
        a['uno'] = 'soy un loco!'
        a['dos'] = 'que haces fiera'

    hexData = '18000000 736f7920 756e206c 6f636f21 71756520 68616365 73206669 657261'


class Test_asciiz_no_nul_raises_clear_error(unittest.TestCase):
    """Regression test for #2099: asciiz field with no NUL raises descriptive ValueError.

    Local test (no remote target). Runs with pytest -m 'not remote'.
    """
    def test_asciiz_missing_nul_raises_value_error_with_field_name(self):
        from impacket.structure import Structure
        class WithAsciiz(Structure):
            structure = (('name', 'z'),)
        with six.assertRaisesRegex(self, ValueError, r"NUL terminator"):
            WithAsciiz(b'NoNULhere')
        with self.assertRaises(ValueError) as ctx:
            WithAsciiz(b'Truncated')
        self.assertIn('name', str(ctx.exception),
                      "Exception message should include the field name")

    def test_session_like_structure_truncated_asciiz_raises_clear_error(self):
        """Regression for #2099: structure with length-prefixed blob then asciiz (like SMB NativeOS) raises clear ValueError when no NUL."""
        from impacket.structure import Structure
        # Mimics SMB session response: length-prefixed blob then asciiz (NativeOS). Set Len=0 so blob consumes 0 bytes.
        class SessionLike(Structure):
            structure = (
                ('Len', '_-Blob', 'self["Len"]'),
                ('Blob', ':'),
                ('NativeOS', 'z=""'),
            )
        inst = SessionLike()
        inst['Len'] = 0
        with self.assertRaises(ValueError) as ctx:
            inst.fromString(b'TruncatedOrMalformed')
        msg = str(ctx.exception)
        self.assertIn('NUL', msg, "Message should mention missing NUL terminator")
        self.assertIn('NativeOS', msg, "Message should identify the field (NativeOS)")


class Test_AAA(_StructureTest, unittest.TestCase):
    class theClass(Structure):
        commonHdr = ()
        structure = (
            ('iv', '!L=((init_vector & 0xFFFFFF) << 8) | ((pad & 0x3f) << 2) | (keyid & 3)'),
            ('init_vector', '_', '(iv >> 8)'),
            ('pad', '_', '((iv >>2) & 0x3F)'),
            ('keyid', '_', '( iv & 0x03 )'),
            ('dataLen', '_-data', 'len(inputDataLeft)-4'),
            ('data', ':'),
            ('icv', '>L'),
        )

    def populate(self, a):
        a['init_vector'] = 0x01020304
        # a['pad']=int('01010101',2)
        a['pad'] = int('010101', 2)
        a['keyid'] = 0x07
        a['data'] = "\xA0\xA1\xA2\xA3\xA4\xA5\xA6\xA7\xA8\xA9"
        a['icv'] = 0x05060708
        # a['iv'] = 0x01020304

    hexData = '02030457 a0a1a2a3 a4a5a6a7 a8a90506 0708'



class Test_StructureCachingAndEdgeCases(unittest.TestCase):
    def test_constant_and_dynamic_defaults(self):
        class DefaultsStruct(Structure):
            structure = (
                ('pos_int', '<H=42'),
                ('neg_int', '<h=-7'),
                ('hex_int', '<L=0xdeadbeef'),
                ('bytes_def', '4s=b"ABCD"'),
                ('str_def', 'z="hello"'),
                ('payload', ':'),
                ('dyn_len', '<H=len(payload) + 1'),
                ('dyn_ref', '<L=pos_int * 2'),
            )

        inst = DefaultsStruct()
        inst['payload'] = b'xyz'
        inst['pos_int'] = 10
        raw = inst.getData()

        expected = b''.join([
            b'\x0a\x00',
            b'\xf9\xff',
            b'\xef\xbe\xad\xde',
            b'ABCD',
            b'hello\x00',
            b'xyz',
            b'\x04\x00',
            b'\x14\x00\x00\x00',
        ])
        self.assertEqual(raw, expected)

        # Explicitly overriding a constant default must take precedence
        inst2 = DefaultsStruct()
        inst2['pos_int'] = 1
        inst2['neg_int'] = 2
        inst2['hex_int'] = 3
        inst2['bytes_def'] = b'WXYZ'
        inst2['str_def'] = 'hi'
        inst2['payload'] = b'a'
        inst2['dyn_len'] = 99
        inst2['dyn_ref'] = 100
        raw2 = inst2.getData()
        self.assertEqual(raw2[:8], b'\x01\x00\x02\x00\x03\x00\x00\x00')
        self.assertIn(b'WXYZhi\x00a', raw2)
        self.assertTrue(raw2.endswith(b'\x63\x00\x64\x00\x00\x00'))

    def test_mutable_default_not_shared(self):
        from impacket.structure import _parse_fmt_pack

        # Mutable literals must not be cached as shared constant values
        parsed_list = _parse_fmt_pack('B*B=[1, 2]')
        self.assertEqual(parsed_list[0], '=')
        self.assertFalse(parsed_list[2])

        class MutableDefaultStruct(Structure):
            structure = (
                ('arr', 'B*B=[1, 2]'),
            )

        a = MutableDefaultStruct()
        b_inst = MutableDefaultStruct()
        self.assertEqual(a.getData(), b'\x02\x01\x02')
        self.assertEqual(b_inst.getData(), b'\x02\x01\x02')

        # Unpacking produces independent list instances
        u1 = MutableDefaultStruct(b'\x02\x01\x02')
        u2 = MutableDefaultStruct(b'\x02\x01\x02')
        u1['arr'].append(3)
        self.assertEqual(u2['arr'], [1, 2])

    def test_mutable_list_structure_and_commonHdr_fallback(self):
        class DynamicListStruct(Structure):
            commonHdr = [
                ('hdr_len', '<H-body'),
            ]
            structure = [
                ('opt_ptr', '<L&opt'),
                ('body', ':'),
                ('opt', '<H'),
            ]

        inst = DynamicListStruct()
        self.assertEqual(inst.formatForField('hdr_len'), '<H-body')
        self.assertEqual(inst.findLengthFieldFor('body'), 'hdr_len')
        self.assertEqual(inst.findAddressFieldFor('opt'), 'opt_ptr')
        self.assertIsNone(inst.findAddressFieldFor('body'))

        inst['body'] = b'hello'
        inst['opt'] = 0x1234
        raw = inst.getData()
        parsed = DynamicListStruct(raw)
        self.assertEqual(parsed['hdr_len'], 5)
        self.assertEqual(parsed['body'], b'hello')
        self.assertEqual(parsed['opt'], 0x1234)

        # Mutating the list structure dynamically must be reflected immediately
        inst2 = DynamicListStruct()
        inst2.structure = list(DynamicListStruct.structure) + [('extra', '<B=7')]
        self.assertEqual(inst2.formatForField('extra'), '<B=7')
        inst2['body'] = b'ab'
        raw2 = inst2.getData()
        self.assertTrue(raw2.endswith(b'\x07'))

    def test_unhashable_tuple_descriptor_fallback(self):
        class UnhashableTupleStruct(Structure):
            commonHdr = ()
            structure = (
                ['a', '<H=5'],
                ['b', '<B=9'],
            )

        inst = UnhashableTupleStruct()
        self.assertEqual(inst.formatForField('a'), '<H=5')
        self.assertEqual(inst.getData(), b'\x05\x00\x09')
        parsed = UnhashableTupleStruct(b'\x05\x00\x09')
        self.assertEqual(parsed['a'], 5)
        self.assertEqual(parsed['b'], 9)

    def test_specifiers_encoding_alignment_and_roundtrip(self):
        class MixedStruct(Structure):
            ENCODING = 'utf-8'
            alignment = 4
            commonHdr = (
                ('magic', "'HDR"),
                ('blob_len', '<H-blob'),
            )
            structure = (
                ('opt_ptr', '<L&opt_val'),
                ('blob', ':'),
                ('cstr', 'z'),
                ('ustr', 'u'),
                ('wstr', 'w'),
                ('opt_val', '<H'),
            )

        inst = MixedStruct()
        self.assertEqual(inst.b('caf\xe9'), 'caf\xe9'.encode('utf-8'))
        self.assertEqual(inst.findAddressFieldFor('opt_val'), 'opt_ptr')
        self.assertEqual(inst.findLengthFieldFor('blob'), 'blob_len')
        self.assertEqual(inst.formatForField('wstr'), 'w')
        with self.assertRaises(Exception):
            inst.formatForField('nonexistent')

        inst['blob'] = b'\xde\xad\xbe'
        inst['cstr'] = 'abc'
        inst['ustr'] = 'hi'.encode('utf-16-le')
        inst['wstr'] = 'ok'.encode('utf-16-le')
        inst['opt_val'] = 0x4242

        raw = inst.getData()
        self.assertEqual(len(raw) % 4, 0)

        # Round-trip parity
        rt = MixedStruct(raw)
        self.assertEqual(rt['magic'], 'HDR')
        self.assertEqual(rt['blob_len'], 3)
        self.assertEqual(rt['blob'], b'\xde\xad\xbe')
        self.assertEqual(rt['cstr'], 'abc')
        self.assertEqual(rt['ustr'], 'hi'.encode('utf-16-le'))
        self.assertEqual(rt['wstr'], 'ok'.encode('utf-16-le'))
        self.assertEqual(rt['opt_val'], 0x4242)
        self.assertEqual(rt.getData(), raw)

        # Optional field omitted (opt_val not set -> opt_ptr == 0)
        sparse = MixedStruct()
        sparse['blob'] = b'x'
        sparse['cstr'] = 'a'
        sparse['ustr'] = 'b'.encode('utf-16-le')
        sparse['wstr'] = 'c'.encode('utf-16-le')
        raw_sparse = sparse.getData()
        rt_sparse = MixedStruct(raw_sparse)
        self.assertEqual(rt_sparse['opt_ptr'], 0)
        self.assertIsNone(rt_sparse['opt_val'])
        self.assertEqual(rt_sparse.getData(), raw_sparse)

if __name__ == "__main__":
    unittest.main(verbosity=1)
